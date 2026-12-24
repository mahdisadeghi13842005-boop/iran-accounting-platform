namespace AccountantHub.Reporting.Abstractions;

/// <summary>
/// Engine-agnostic PDF rendering port. Concrete implementation stays isolated in Infrastructure
/// and remains undecided until PoC #2 Sign-Off.
/// </summary>
public interface IPdfReportRenderer
{
    string RendererName { get; }
}
