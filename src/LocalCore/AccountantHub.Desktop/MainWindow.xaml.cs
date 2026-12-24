using System.Windows;
using AccountantHub.Contracts.LocalApi;

namespace AccountantHub.Desktop;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        ContractMarker = new LocalApiContractsMarker("0.4.1");
    }

    public LocalApiContractsMarker ContractMarker { get; }
}
