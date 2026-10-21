using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Foundation;
using Windows.Foundation.Collections;
using Microsoft.UI.Windowing;


// To learn more about WinUI, the WinUI project structure,
// and more about our project templates, see: http://aka.ms/winui-project-info.

namespace AegisX
{
    /// <summary>
    /// An empty window that can be used on its own or navigated to within a Frame.
    /// </summary>
    public sealed partial class MainWindow : Window
    {
        
        public MainWindow()
        {
            this.InitializeComponent();

            contentFrame.Navigate(typeof(Pages.DashboardPage));

        }

        private void navigationView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
        {
            if (args.IsSettingsSelected)
            {
                contentFrame.Navigate(typeof(SettingsPage));
                return;
            }
            if (args.SelectedItem is NavigationViewItem selectedItem)
            {
                switch (selectedItem.Tag?.ToString())
                {
                    case "Home":
                        contentFrame.Navigate(typeof(Pages.DashboardPage));
                        break;
                    case "Agent Monitor":
                        contentFrame.Navigate(typeof(Pages.AgentMonitorPage));
                        break;
                    case "Settings":
                        contentFrame.Navigate(typeof(SettingsPage));
                        break;

                }
            }
        }

        public void ApplyTheme(string theme)
        {
            RootGrid.RequestedTheme = theme switch {
            "Light" => ElementTheme.Light,
            "Dark" => ElementTheme.Dark,
            _=> ElementTheme.Default,
            };
           
        }
    }

    
}
