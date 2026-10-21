using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Foundation;
using Windows.Foundation.Collections;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage;

// To learn more about WinUI, the WinUI project structure,
// and more about our project templates, see: http://aka.ms/winui-project-info.

namespace AegisX;

/// <summary>
/// An empty page that can be used on its own or navigated to within a Frame.
/// </summary>
public sealed partial class SettingsPage : Page
{
    private bool _isInitializing = true;
    public SettingsPage()
    {
        InitializeComponent();

        string savedTheme= Windows.Storage.ApplicationData.Current.LocalSettings.Values["AppTheme"] as string ?? "System";
        ThemeComboBox.SelectedIndex = savedTheme switch
        {
            "Light" => 0,
            "Dark" => 1,
            _ => 2, // System
        };
        _isInitializing = false;
    }
    
    private void Color_switch(
        Object sender,
        SelectionChangedEventArgs e)
    {
        if (_isInitializing) return;
        if (ThemeComboBox.SelectedItem is not ComboBoxItem selectedItem) return;

        string theme = selectedItem.Content?.ToString() ?? "System";

        App.Mainwindow?.ApplyTheme(theme);
        Windows.Storage.ApplicationData.Current.LocalSettings.Values["AppTheme"] = theme;
    }
}
