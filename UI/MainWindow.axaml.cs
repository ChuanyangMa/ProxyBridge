using System.Globalization;
using Avalonia.Controls;
using Avalonia.Threading;

namespace ProxyBridge;

public partial class MainWindow : Window
{
    private static readonly string[] ByteUnits = ["B", "KiB", "MiB", "GiB", "TiB"];
    private readonly BridgeEngine _engine = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(350) };
    private int _hostRevision, _sessionRevision;
    private bool _resolving, _detecting, _starting, _stopping, _closing, _allowClose;
    private ConnectionDialog? _dialog;

    public MainWindow()
    {
        InitializeComponent();
        HostBox.PropertyChanged += (_, change) =>
        {
            if (change.Property == ComboBox.TextProperty)
                _ = ResolveHostAsync(HostBox.Text?.Trim() ?? "");
        };
        DetectButton.Click += async (_, _) => await DetectProxyAsync();
        ActionButton.Click += async (_, _) =>
        {
            if (_engine.IsActive || _starting) await DisconnectAsync();
            else await ConnectAsync();
        };
        _engine.Status += OnBridgeStatus;
        _engine.ConfirmHost = async text => await ShowPromptAsync(text, false) is not null;
        _engine.PromptSecret = text => ShowPromptAsync(text, true);
        _timer.Tick += (_, _) => RefreshTraffic();
        Opened += async (_, _) =>
        {
            await Task.WhenAll(LoadAliasesAsync(), DetectProxyAsync());
        };
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            _timer.Stop();
            _engine.Status -= OnBridgeStatus;
            _engine.Dispose();
        };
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
            if (revision == _hostRevision && !_closing) ShowStatus(ex.Message, true);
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

    private async Task DetectProxyAsync()
    {
        if (_detecting) return;
        _detecting = true;
        var original = ProxyBox.Text;
        Refresh();
        try
        {
            var detected = await SystemProxy.DetectAsync();
            if (_closing || _engine.IsActive || _starting || ProxyBox.Text != original) return;
            if (detected is not null)
            {
                ProxyBox.Text = detected;
                ShowStatus("已检测到本机代理");
            }
            else ShowStatus("未检测到本机代理，请填写地址和端口。");
        }
        catch (Exception)
        {
            if (!_closing && !_engine.IsActive) ShowStatus("无法检测本机代理，可手动填写。");
        }
        finally
        {
            _detecting = false;
            Refresh();
        }
    }

    private async Task ConnectAsync()
    {
        if (_starting || _stopping || _resolving || _closing) return;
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
        try
        {
            var start = _engine.StartAsync(options);
            Refresh();
            await start;
        }
        catch (Exception ex)
        {
            if (!_closing && revision == _sessionRevision) ShowStatus(ex.Message, true);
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
        _stopping = true;
        _dialog?.Close();
        Refresh();
        try
        {
            await _engine.StopAsync();
            ShowStatus("已断开");
        }
        catch (Exception ex) { ShowStatus(ex.Message, true); }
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

    private void OnBridgeStatus(string message) => Dispatcher.UIThread.Post(() =>
    {
        if (_closing || _stopping) return;
        if (!_engine.IsActive) _dialog?.Close();
        ShowStatus(message);
        Refresh();
    });

    private void ShowStatus(string message, bool error = false)
    {
        StatusText.Text = message;
        ToolTip.SetTip(StatusText, message);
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
