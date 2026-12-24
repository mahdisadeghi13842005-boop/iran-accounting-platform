namespace AccountantHub.Contracts.Common.Classification;

/// <summary>
/// Marks a contract property carrying classified or sensitive data.
/// Presence of a classified field in a DTO does not by itself authorize transmission or display;
/// authorization, projection filtering, and DB-level controls remain mandatory.
/// </summary>
[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field, AllowMultiple = false)]
public sealed class ClassifiedDataFieldAttribute : Attribute
{
    public ClassifiedDataFieldAttribute(DataSensitivityLevel sensitivity, string justification)
    {
        Sensitivity = sensitivity;
        Justification = justification;
    }

    public DataSensitivityLevel Sensitivity { get; }
    public string Justification { get; }
    public string? ApprovedByAdr { get; init; }
}
