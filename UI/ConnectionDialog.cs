using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;

namespace ProxyBridge;

internal sealed class ConnectionDialog : Window
{
    public ConnectionDialog(string message, bool secret)
    {
        Title = secret ? "解锁 SSH 私钥" : "确认服务器身份";
        Width = 450;
        MaxWidth = 540;
        MinWidth = 320;
        SizeToContent = SizeToContent.Height;
        CanResize = false;
        ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var body = new StackPanel { Spacing = 14, Margin = new Thickness(22) };
        body.Children.Add(new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap });
        var input = new TextBox { PasswordChar = '●', IsUndoEnabled = false, MinHeight = 36 };
        if (secret)
        {
            AutomationProperties.SetName(input, "私钥口令");
            body.Children.Add(input);
        }
        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8, Margin = new Thickness(0, 3, 0, 0)
        };
        var cancel = new Button { Content = "取消", IsCancel = true };
        var accept = new Button { Content = secret ? "解锁" : "信任并连接", IsDefault = secret };
        cancel.Classes.Add("secondary");
        accept.Classes.Add("primary");
        cancel.Click += (_, _) => Close();
        accept.Click += (_, _) => Close(secret ? input.Text : "");
        buttons.Children.Add(cancel);
        buttons.Children.Add(accept);
        body.Children.Add(buttons);
        Content = body;
        Opened += (_, _) => { if (secret) input.Focus(); else cancel.Focus(); };
        Closed += (_, _) => input.Clear();
        KeyDown += (_, e) => { if (e.Key == Key.Escape) { e.Handled = true; Close(); } };
    }
}
