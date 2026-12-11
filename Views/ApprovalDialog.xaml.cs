using System;
using System.Threading.Tasks;
using AegisX.Models;
using AegisX.Services;
using AegisX.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace AegisX.Views;

public sealed partial class ApprovalDialog : ContentDialog
{
    private static bool _isDialogOpen;
    private bool _isClosing;

    public PendingApprovalRequest Request { get; }
    public string? Outcome { get; private set; }

    public ApprovalDialog(PendingApprovalRequest request)
    {
        Request = request ?? throw new ArgumentNullException(nameof(request));
        InitializeComponent();
        RequestedTheme = App.EffectiveTheme;
    }

    public static async Task ShowAndResolveAsync(MainViewModel viewModel, XamlRoot? xamlRoot)
    {
        if (_isDialogOpen || xamlRoot is null || viewModel.PendingApproval is null)
        {
            return;
        }

        _isDialogOpen = true;
        try
        {
            var request = viewModel.PendingApproval;
            var dialog = new ApprovalDialog(request)
            {
                XamlRoot = xamlRoot
            };

            await dialog.ShowAsync();
            if (dialog.Outcome is { } outcome)
            {
                var (ok, error) = await viewModel.ResolvePendingApprovalAsync(outcome, request);
                if (!ok && !string.IsNullOrWhiteSpace(error))
                {
                    viewModel.ReportNonFatalError(error);
                }
            }
        }
        catch (Exception ex)
        {
            AegisClientLogger.Warn("ApprovalDialog", "Failed showing or resolving approval dialog.", ex);
            viewModel.ReportNonFatalError($"Approval prompt error: {ex.Message}");
        }
        finally
        {
            _isDialogOpen = false;
        }
    }

    private void ResolveWith(string outcome)
    {
        if (_isClosing) return;
        _isClosing = true;
        Outcome = outcome;
        Hide();
    }

    private void OnAllowOnceClick(object sender, RoutedEventArgs e) => ResolveWith("once");

    private void OnAllowSessionClick(object sender, RoutedEventArgs e) => ResolveWith("session");

    private void OnDenyClick(object sender, RoutedEventArgs e) => ResolveWith("deny");

    private void OnDialogKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Escape)
        {
            e.Handled = true;
            if (_isClosing) return;
            _isClosing = true;
            Outcome = null;
            Hide();
        }
    }
}
