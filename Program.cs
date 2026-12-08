using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;

namespace ProxyBridge;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (AskPass.TryRun(args, out var result))
            return result;
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect();
}

public sealed class App : Application
{
    public override void Initialize()
    {
        Name = "ProxyBridge";
        RequestedThemeVariant = ThemeVariant.Light;
        Styles.Add((Styles)AvaloniaXamlLoader.Load(new Uri("avares://ProxyBridge/UI/Theme.axaml")));
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new MainWindow();
        base.OnFrameworkInitializationCompleted();
    }
}
