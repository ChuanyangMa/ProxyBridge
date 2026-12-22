using System.Globalization;
using Avalonia.Controls;
using Avalonia.Threading;

namespace ProxyBridge;

public partial class MainWindow : Window
{
    private static readonly string[] ByteUnits = ["B", "KiB", "MiB", "GiB", "TiB"];
    private readonly BridgeEngine _engine = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(350) };
    private int _hostRevision, _sessionRevision, _activeSessionId;
    private bool _resolving, _detecting, _starting, _stopping, _closing, _allowClose;
    private CancellationTokenSource? _detectCancellation;
    private ConnectionDialog? _dialog;

    public MainWindow()
    {
        InitializeComponent();
        HostBox.PropertyChanged += (_, change) =>
        {
            if (change.Property == ComboBox.TextProperty)
                _ = ResolveHostAsync(HostBox.Text?.Trim() ?? "");
        };
        ProxyBox.PropertyChanged += (_, change) =>
        {
            if (change.Property == TextBox.TextProperty)
                CancelPendingDetection();
        };
        DetectButton.Click += async (_, _) =>
        {
            try { await DetectProxyAsync(userInitiated: true); }
            catch (Exception ex)
            {
                Diagnostics.Write("ui", $"detect_click_unhandled={ex.GetType().Name}");
                if (!_closing) ShowStatus(Diagnostics.FormatError(ex), true);
            }
        };
        ActionButton.Click += async (_, _) =>
        {
            try
            {
                if (_engine.IsActive || _starting) await DisconnectAsync();
                else await ConnectAsync();
            }
            catch (Exception ex)
            {
                Diagnostics.Write("ui", $"action_click_unhandled={ex.GetType().Name}");
                if (!_closing) ShowStatus(Diagnostics.FormatError(ex), true);
            }
        };
        _engine.StatusChanged += OnBridgeStatus;
        _engine.ConfirmHost = async text => await ShowPromptAsync(text, false) is not null;
        _engine.PromptSecret = text => ShowPromptAsync(text, true);
        _timer.Tick += (_, _) => RefreshTraffic();
        Opened += async (_, _) =>
        {
            await Task.WhenAll(LoadAliasesAsync(), DetectProxyAsync(userInitiated: false));
        };
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            CancelPendingDetection();
            _timer.Stop();
            _engine.StatusChanged -= OnBridgeStatus;
            _engine.Dispose();
        };
    }

    private void CancelPendingDetection()
    {
        var cts = _detectCancellation;
        _detectCancellation = null;
        if (cts is null) return;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    private async Task LoadAliasesAsync()
    {
        try
        {
            var aliases = await HostDiscovery.GetAliasesAsync();
            if (_closing) return;
            var selectFirst = _hostRevision == 0 && string.IsNullOrWhiteSpace(HostBox.Text);
            HostBox.ItemsSource = aliases;
            if (selectFirst && aliases.Count > 0)
            {
                HostBox.SelectedItem = aliases[0];
                HostBox.Text = aliases[0];
            }
        }
        catch (Exception)
        {
            if (!_closing) ShowStatus("无法读取 SSH 配置，可手动填写远端地址和用户名。");
        }
    }

    private async Task ResolveHostAsync(string host)
    {
        var revision = ++_hostRevision;
        PasswordBox.Clear();
        AddressBox.Clear();
        UserBox.Clear();
        PortBox.Text = "22";
        _resolving = host.Length > 0;
        Refresh();
        if (!_resolving) return;
        try
        {
            await Task.Delay(200);
            if (revision != _hostRevision || _closing) return;
            var details = await HostDiscovery.ResolveAsync(host);
            if (revision != _hostRevision || _closing) return;
            AddressBox.Text = details.Address;
            UserBox.Text = details.User;
            PortBox.Text = details.Port.ToString(CultureInfo.InvariantCulture);
            ShowStatus("未连接");
        }
        catch (Exception ex)
        {
            if (revision == _hostRevision && !_closing) ShowStatus(Diagnostics.FormatError(ex), true);
        }
        finally
        {
            if (revision == _hostRevision)
            {
                _resolving = false;
                Refresh();
            }
        }
    }

    private async Task DetectProxyAsync(bool userInitiated = true)
    {
        if (_detecting) return;
        CancelPendingDetection();
        using var cts = new CancellationTokenSource();
        _detectCancellation = cts;
        _detecting = true;
        var original = ProxyBox.Text;
        Refresh();
        try
        {
            var result = await SystemProxy.DetectDetailedAsync(original, cts.Token);
            if (_closing || _engine.IsActive || _starting || ProxyBox.Text != original || cts.IsCancellationRequested)
                return;
            Diagnostics.Write("proxy", $"detect user={userInitiated} kind={result.Kind} endpoint={result.Endpoint ?? "none"}");
            if (result.Endpoint is not null &&
                result.Kind is ProxyDetectionKind.SystemProxy or ProxyDetectionKind.LocalProxyDetected)
            {
                ProxyBox.Text = result.Endpoint;
            }
            if (userInitiated || result.Endpoint is not null || string.IsNullOrWhiteSpace(original))
                ShowStatus(result.Message, result.IsError);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
        catch (Exception ex)
        {
            Diagnostics.Write("proxy", $"detect_error={ex.GetType().Name}");
            if (!_closing && !_engine.IsActive && !cts.IsCancellationRequested)
                ShowStatus("无法检测本机代理，可手动填写。");
        }
        finally
        {
            if (ReferenceEquals(_detectCancellation, cts)) _detectCancellation = null;
            _detecting = false;
            Refresh();
        }
    }

    private async Task ConnectAsync()
    {
        if (_starting || _stopping || _resolving || _closing)
        {
            Diagnostics.Write("ui", $"connect_skipped starting={_starting} stopping={_stopping} resolving={_resolving} closing={_closing}");
            if (_resolving && !_closing) ShowStatus("正在解析 SSH 主机配置，请稍候…");
            return;
        }
        CancelPendingDetection();
        var address = AddressBox.Text?.Trim() ?? "";
        var user = UserBox.Text?.Trim() ?? "";
        if (address.Length == 0) { FieldError(AddressBox, "请填写远端地址。"); return; }
        if (user.Length == 0) { FieldError(UserBox, "请填写 SSH 用户名。"); return; }
        if (!int.TryParse(PortBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
        {
            FieldError(PortBox, "SSH 端口应在 1 到 65535 之间。");
            return;
        }
        if (!SystemProxy.TryParse(ProxyBox.Text?.Trim() ?? "", out var proxyHost, out var proxyPort))
        {
            FieldError(ProxyBox, "请填写有效的本机代理地址和端口，例如 127.0.0.1:7890。");
            return;
        }
        var alias = HostBox.Text?.Trim() ?? "";
        var at = alias.LastIndexOf('@');
        if (at >= 0) alias = alias[(at + 1)..];
        var options = new BridgeOptions(alias, address, user, port, PasswordBox.Text ?? "", proxyHost, proxyPort);
        var revision = ++_sessionRevision;
        _starting = true;
        ShowStatus("正在连接…");
        Diagnostics.Write("ui", $"connect_start rev={revision} target={options} proxy={proxyHost}:{proxyPort}");
        try
        {
            var start = _engine.StartAsync(options);
            _activeSessionId = _engine.SessionId;
            Refresh();
            await start;
        }
        catch (Exception ex)
        {
            Diagnostics.Write("ui", $"connect_failed rev={revision} type={ex.GetType().Name} msg={ex.Message}");
            if (!_closing && revision == _sessionRevision) ShowStatus(Diagnostics.FormatError(ex), true);
        }
        finally
        {
            if (revision == _sessionRevision) _starting = false;
            PasswordBox.Clear();
            Refresh();
        }
    }

    private void FieldError(TextBox field, string message)
    {
        ShowStatus(message, true);
        field.Focus();
        field.SelectAll();
    }

    private async Task DisconnectAsync()
    {
        if (_stopping) return;
        ++_sessionRevision;
        _activeSessionId = 0;
        _stopping = true;
        _dialog?.Close();
        Refresh();
        try
        {
            await _engine.StopAsync();
            ShowStatus("已断开");
        }
        catch (Exception ex)
        {
            Diagnostics.Write("ui", $"disconnect_failed type={ex.GetType().Name} msg={ex.Message}");
            ShowStatus(Diagnostics.FormatError(ex), true);
        }
        finally
        {
            _starting = _stopping = false;
            PasswordBox.Clear();
            Refresh();
            if (_closing && IsVisible) { _allowClose = true; Close(); }
        }
    }

    private async void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_allowClose) return;
        _closing = true;
        _dialog?.Close();
        if (!_engine.IsActive && !_starting && !_stopping) return;
        e.Cancel = true;
        if (_stopping) return;
        await DisconnectAsync();
    }

    private void OnBridgeStatus(BridgeStatusEvent update) => Dispatcher.UIThread.Post(() =>
    {
        if (_closing || _stopping || update.SessionId != _activeSessionId) return;
        if (!_engine.IsActive) _dialog?.Close();
        ShowStatus(update.Message, error: update.Kind == BridgeStatusKind.Error);
        Refresh();
    });

    private void ShowStatus(string message, bool error = false)
    {
        var text = string.IsNullOrWhiteSpace(message) ? (error ? "连接失败，请查看日志。" : "未连接") : message;
        StatusText.Text = text;
        ToolTip.SetTip(StatusText, text);
        StatusDot.Classes.Clear();
        if (error) StatusDot.Classes.Add("failed");
        else if (_engine.IsConnected) StatusDot.Classes.Add("connected");
        else if (_engine.IsActive || _starting) StatusDot.Classes.Add("pending");
    }

    private void Refresh()
    {
        var active = _engine.IsActive || _starting || _stopping;
        HostBox.IsEnabled = !active;
        AddressBox.IsEnabled = UserBox.IsEnabled = PortBox.IsEnabled = PasswordBox.IsEnabled = !active && !_resolving;
        ProxyBox.IsEnabled = !active;
        DetectButton.IsEnabled = !active && !_detecting;
        ActionButton.IsEnabled = !_closing && !_stopping && !_resolving;
        ActionButton.Content = _stopping ? "正在断开…" : active ? "断开" : "连接";
        ForwardPortText.Text = _engine.RemotePort > 0 && _engine.IsConnected
            ? _engine.RemotePort.ToString(CultureInfo.InvariantCulture) : "自动分配";
        _timer.IsEnabled = active && !_closing;
        RefreshTraffic();
    }

    private void RefreshTraffic()
    {
        UploadText.Text = $"↑ {FormatBytes(_engine.UploadedBytes)}";
        DownloadText.Text = $"↓ {FormatBytes(_engine.DownloadedBytes)}";
    }

    private static string FormatBytes(long bytes)
    {
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < ByteUnits.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return $"{value:0.##} {ByteUnits[unit]}";
    }

    private Task<string?> ShowPromptAsync(string message, bool secret)
    {
        var result = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Dispatcher.UIThread.Post(async () =>
        {
            if (_closing || _stopping || !_engine.IsActive || !IsVisible || _dialog is not null)
            {
                result.TrySetResult(null);
                return;
            }
            try
            {
                _dialog = new ConnectionDialog(message, secret) { Icon = Icon };
                result.TrySetResult(await _dialog.ShowDialog<string?>(this));
            }
            catch (Exception) { result.TrySetResult(null); }
            finally { _dialog = null; }
        });
        return result.Task;
    }
}
