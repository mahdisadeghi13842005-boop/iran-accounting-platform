using AccountantHub.Domain.Modules.IdentityAccess;
using Xunit;

namespace AccountantHub.Tests.Unit;

public sealed class UnitTestSkeletonPlaceholder
{
    [Fact]
    public void Domain_skeleton_markers_are_loadable()
    {
        var module = new IdentityAccessDomainModule();
        Assert.Equal("IdentityAccess", module.ModuleName);
    }
}
