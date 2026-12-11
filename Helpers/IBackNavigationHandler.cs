namespace AegisX.Helpers;

/// <summary>
/// Implemented by pages with internal sub-views (e.g., ProjectsRulesPage overview/project/agent drill-down)
/// so app-wide Mouse Back (XButton1) and keyboard Back step out of the sub-view before navigating ContentFrame back.
/// </summary>
internal interface IBackNavigationHandler
{
    bool TryGoBack();
}
