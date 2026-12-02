using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Principal;
using System.Security.Cryptography;
using ServiceController = System.ServiceProcess.ServiceController;
using ServiceControllerStatus = System.ServiceProcess.ServiceControllerStatus;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Navigation;
using System.Windows.Threading;

namespace RDP2FA;

public partial class MainWindow : Window
{
    private CoreResponse? _status;
    private bool _loadingSettings;
    private bool _pendingSetup;
    private bool _migration;
    private bool _rdpNetworkLoaded;
    private bool _rdpNetworkLoading;
    private bool _forcePasswordChange;
    private bool _serviceInstalled;
    private bool _serviceRunning;
    private readonly Dictionary<StackPanel, int> _busyCounts = new();
    private readonly Dictionary<Button, object?> _allowedIPButtonContents = new();
    private readonly DispatcherTimer _operationIndicatorTimer;
    private string? _setupQr;
    private string? _manualSecret;
    private string _accountDisplay = String.Empty;
    private List<QuestionOption> _questionOptions = new();
    private bool _refreshingQuestionChoices;
    private const string AuthenticatorAppInstructions = "Scan the QR code with Google Authenticator, Duo Mobile, Microsoft Authenticator, 2FAS, or another app that supports standard TOTP codes. You can also enter the manual setup key.";

    private ComboBox[] QuestionBoxes => new[] { Question1, Question2, Question3 };
    private TextBox[] AnswerBoxes => new[] { Answer1, Answer2, Answer3 };
    private TextBox[] OtpBoxes => new[] { Otp1, Otp2, Otp3, Otp4, Otp5, Otp6 };

    public MainWindow()
    {
        InitializeComponent();
        _operationIndicatorTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _operationIndicatorTimer.Tick += (_, _) =>
        {
            _operationIndicatorTimer.Stop();
            foreach (var item in _busyCounts)
                if (item.Value > 0) item.Key.Visibility = Visibility.Visible;
        };
        OtpLimitCombo.ItemsSource = Enumerable.Range(3, 8).ToList();
        RecoveryLimitCombo.ItemsSource = Enumerable.Range(3, 8).ToList();
        Loaded += async (_, _) =>
        {
            await RefreshStatus();
        };
        Loaded += (_, _) => ResetSecurityScroll();
    }

    private async Task RefreshStatus()
    {
        try
        {
            StartServiceButton.Visibility = Visibility.Collapsed;
            ServiceControllerStatus? serviceStatus = await ReadServiceStatus();
            _serviceInstalled = serviceStatus.HasValue;
            _serviceRunning = serviceStatus == ServiceControllerStatus.Running;
            if (!_serviceRunning)
            {
                ShowServiceUnavailable(!_serviceInstalled);
                return;
            }

            _loadingSettings = true;
            CoreResponse? previousStatus = _status;
            _status = await CoreCall(new CoreRequest { Operation = "status" });
            if (_rdpNetworkLoaded && previousStatus != null)
            {
                _status.RDPPort = previousStatus.RDPPort;
                _status.AllowedIPs = previousStatus.AllowedIPs;
                _status.CurrentClientIP = previousStatus.CurrentClientIP;
                _status.CanManageRDPNetwork = previousStatus.CanManageRDPNetwork;
                _status.RDPFirewallReady = previousStatus.RDPFirewallReady;
                _status.NetworkError = previousStatus.NetworkError;
                _status.IsAdministrator = previousStatus.IsAdministrator;
            }
            _accountDisplay = DisplayAccountName(String.IsNullOrWhiteSpace(_status.Account)
                ? WindowsIdentity.GetCurrent().Name
                : (_status.Account ?? WindowsIdentity.GetCurrent().Name));
            AccountText.Text = "Windows account: " + _accountDisplay;
            PasswordDescription.Inlines.Clear();
            PasswordDescription.Inlines.Add(new System.Windows.Documents.Run("Change the password for the signed-in Windows account "));
            var boldAccount = new System.Windows.Documents.Bold();
            boldAccount.Inlines.Add(new System.Windows.Documents.Run(_accountDisplay));
            PasswordDescription.Inlines.Add(boldAccount);
            bool forceChange = _status.IsAdministrator && (_status.ForcePasswordChange || !String.IsNullOrWhiteSpace(_status.ForcePasswordChangeError));
            _forcePasswordChange = forceChange;
            UsersTab.Visibility = _status.IsAdministrator ? Visibility.Visible : Visibility.Collapsed;
            RDPPortGroup.Visibility = _status.IsAdministrator ? Visibility.Visible : Visibility.Collapsed;
            RDPAllowedIPsGroup.Visibility = _status.IsAdministrator ? Visibility.Visible : Visibility.Collapsed;
            AuthenticatorTab.IsEnabled = !forceChange;
            SecurityTab.IsEnabled = !forceChange;
            LogsTab.IsEnabled = !forceChange;
            UsersTab.IsEnabled = _status.IsAdministrator && !forceChange;
            foreach (var tab in new[] { AuthenticatorTab, SecurityTab, LogsTab, UsersTab })
            {
                tab.ToolTip = tab.IsEnabled ? null : "Change the required Windows password to unlock this section.";
                ToolTipService.SetShowOnDisabled(tab, true);
            }
            ForcePasswordNotice.Visibility = forceChange ? Visibility.Visible : Visibility.Collapsed;
            if (forceChange && MainTabs.SelectedItem != ChangePasswordTab && MainTabs.SelectedItem != AboutTab)
                MainTabs.SelectedItem = ChangePasswordTab;
            if (!String.IsNullOrWhiteSpace(_status.ForcePasswordChangeError))
                MessageText.Text = "The force-change setting could not be read. The administrator account remains restricted until the config file is corrected.";
            StatusText.Text = _status.Enrolled ? "2FA enabled" : "2FA disabled";
            StatusIndicator.Fill = new SolidColorBrush((Color)ColorConverter.ConvertFromString(_status.Enrolled ? "#16834A" : "#7B8794"));
            AuthenticatorStatusText.Text = _status.Enrolled
                ? (_status.RecoveryNeeded ? "Existing authenticator is enabled. Add recovery answers to complete account recovery setup." : "Authenticator protection is enabled for " + _accountDisplay + ".")
                : "Authenticator protection is disabled for " + _accountDisplay + ". Complete recovery setup before enabling it.";
            RecoveryStateText.Text = _status.Enrolled && !_status.RecoveryNeeded
                ? "Recovery answers are configured for this Windows account."
                : _status.RecoveryNeeded
                    ? "This existing enrollment needs recovery answers before its security settings can be changed."
                    : "Set three recovery questions before enabling the authenticator. Answers are committed with successful authenticator verification.";

            ConfigureQuestionBoxes(_status.Questions ?? new List<QuestionOption>());
            if (_status.ConfiguredQuestions != null && _status.ConfiguredQuestions.Count == 3)
            {
                SelectConfiguredQuestions(_status.ConfiguredQuestions);
            }

            bool complete = _status.Enrolled && !_status.RecoveryNeeded;
            ConsoleCheckBox.IsEnabled = complete;
            OtpLimitCombo.IsEnabled = complete;
            RecoveryLimitCombo.IsEnabled = complete;
            SaveSettingsButton.IsEnabled = false;
            SaveConsoleButton.IsEnabled = false;
            ConsoleCheckBox.IsChecked = _status.ConsoleEnabled;
            OtpLimitCombo.SelectedItem = _status.OTPAttemptLimit;
            RecoveryLimitCombo.SelectedItem = _status.RecoveryAttemptLimit;
            if (!_rdpNetworkLoaded)
            {
                RDPPortStatusText.Text = "RDP port and firewall settings load when this tab is opened.";
                RDPAllowedIPStatusText.Text = "The suggested address comes from this Windows session. Verify it before restricting access.";
                SetNetworkControlsEnabled(false);
            }

            ContinueSetupButton.Visibility = Visibility.Visible;
            ContinueSetupButton.Content = "Continue";
            UpdateSetupButtonStates();
            RecoveryQuestionsGroup.Visibility = Visibility.Visible;
            bool setupComplete = complete && !_pendingSetup;
            RecoveryStepPage.Visibility = setupComplete ? Visibility.Collapsed : Visibility.Visible;
            AuthenticatorStepPage.Visibility = _pendingSetup || setupComplete ? Visibility.Visible : Visibility.Collapsed;
            AuthenticatorEnrollmentGroup.Visibility = setupComplete ? Visibility.Collapsed : Visibility.Visible;
            CompletedTwoFactorPanel.Visibility = setupComplete || (_pendingSetup && _status.Enrolled) ? Visibility.Visible : Visibility.Collapsed;
            Disable2FAButton.Visibility = _status.Enrolled ? Visibility.Visible : Visibility.Collapsed;
            BackToRecoveryButton.Visibility = _pendingSetup ? Visibility.Visible : Visibility.Collapsed;
            CancelAuthenticatorButton.Visibility = _pendingSetup ? Visibility.Visible : Visibility.Collapsed;
            VerifyEnableButton.Visibility = _pendingSetup ? Visibility.Visible : Visibility.Collapsed;
            UpdateSetupButtonStates();
            if (_pendingSetup)
            {
                AuthenticatorSetupPanel.Visibility = Visibility.Visible;
                AuthenticatorInstructions.Text = _migration
                    ? "Enter a current code from the existing authenticator to finish recovery setup."
                    : AuthenticatorAppInstructions + " Then enter its current six-digit code.";
            }
            else
            {
                AuthenticatorSetupPanel.Visibility = Visibility.Collapsed;
                if (!setupComplete) AuthenticatorInstructions.Text = "Complete the recovery questions first.";
                ClearOtp();
            }
            UpdatePasswordActionStates();
        }
        catch (Exception)
        {
            ShowServiceUnavailable(!_serviceInstalled);
        }
        finally
        {
            _loadingSettings = false;
        }
    }

    private static Task<ServiceControllerStatus?> ReadServiceStatus()
    {
        return Task.Run<ServiceControllerStatus?>(() =>
        {
            try
            {
                using (var service = new ServiceController("2FA-RDP-Service"))
                    return service.Status;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        });
    }

    private void ShowServiceUnavailable(bool serviceMissing)
    {
        UsersTab.Visibility = Visibility.Collapsed;
        RDPPortGroup.Visibility = Visibility.Collapsed;
        RDPAllowedIPsGroup.Visibility = Visibility.Collapsed;
        AccountText.Text = "Windows account settings are unavailable.";
        StatusText.Text = serviceMissing ? "RDP-2FA service not installed" : "RDP-2FA service unavailable";
        StatusIndicator.Fill = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#B42318"));
        AuthenticatorStatusText.Text = serviceMissing
            ? "The RDP-2FA background service is not installed. Install or repair RDP-2FA to manage protected settings."
            : "The RDP-2FA background service is stopped or could not be reached. Start it to reload protected account settings.";
        VerifyEnableButton.IsEnabled = false;
        SaveSettingsButton.IsEnabled = false;
        SaveConsoleButton.IsEnabled = false;
        ConsoleCheckBox.IsEnabled = false;
        OtpLimitCombo.IsEnabled = false;
        RecoveryLimitCombo.IsEnabled = false;
        RDPPortBox.IsEnabled = false;
        ApplyRDPPortButton.IsEnabled = false;
        AllowedIPBox.IsEnabled = false;
        AddAllowedIPButton.IsEnabled = false;
        AddCurrentIPButton.IsEnabled = false;
        AllowedIPsList.IsEnabled = false;
        RemoveAllowedIPButton.IsEnabled = false;
        AuthenticatorTab.IsEnabled = false;
        SecurityTab.IsEnabled = false;
        LogsTab.IsEnabled = false;
        UsersTab.IsEnabled = false;
        foreach (var tab in new[] { AuthenticatorTab, SecurityTab, LogsTab, UsersTab })
        {
            tab.ToolTip = "Protected account status is unavailable. Start the RDP-2FA service first.";
            ToolTipService.SetShowOnDisabled(tab, true);
        }
        string reason = serviceMissing
            ? "The service is not installed. Install or repair RDP-2FA."
            : "Protected account status could not be read. No changes were made.";
        SetButtonAvailability(ContinueSetupButton, false, reason);
        SetButtonAvailability(VerifyEnableButton, false, reason);
        SetButtonAvailability(SaveSettingsButton, false, reason);
        SetButtonAvailability(SaveConsoleButton, false, reason);
        SetButtonAvailability(ApplyRDPPortButton, false, reason);
        SetButtonAvailability(AddAllowedIPButton, false, reason);
        SetButtonAvailability(AddCurrentIPButton, false, reason);
        SetButtonAvailability(RemoveAllowedIPButton, false, reason);
        MessageText.Text = serviceMissing
            ? "RDP-2FA service is not installed. Install or repair the application."
            : "Protected account settings could not be read. Start the service, then reload the management app.";
        MessageText.Foreground = (Brush)FindResource("ErrorBrush");
        StartServiceButton.Content = serviceMissing ? "Service not installed" : "Start service";
        StartServiceButton.IsEnabled = !serviceMissing;
        StartServiceButton.ToolTip = serviceMissing
            ? "Install or repair RDP-2FA to restore its background service."
            : "Start the RDP-2FA background service and reload account settings.";
        StartServiceButton.Visibility = Visibility.Visible;
    }

    private async void StartService_Click(object sender, RoutedEventArgs e)
    {
        if (!_serviceInstalled)
        {
            ShowServiceUnavailable(true);
            return;
        }

        StartServiceButton.IsEnabled = false;
        StartServiceButton.Content = "Starting…";
        MessageText.Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#596579"));
        MessageText.Text = "Starting the RDP-2FA service…";
        try
        {
            ServiceControllerStatus? current = await ReadServiceStatus();
            if (!current.HasValue)
            {
                _serviceInstalled = false;
                ShowServiceUnavailable(true);
                return;
            }
            if (current != ServiceControllerStatus.Running)
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = Process.GetCurrentProcess().MainModule?.FileName ?? Process.GetCurrentProcess().ProcessName + ".exe",
                    Arguments = "--start-service",
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var process = Process.Start(startInfo))
                {
                    if (process == null) throw new InvalidOperationException("Windows could not start the service request.");
                    bool exited = await Task.Run(() => process.WaitForExit(30000));
                    if (!exited) throw new TimeoutException("The elevated service-start request timed out.");
                    if (process.ExitCode != 0) throw new InvalidOperationException("Windows rejected the service-start request. Try again and approve the administrator prompt.");
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(20);
                while (DateTime.UtcNow < deadline)
                {
                    current = await ReadServiceStatus();
                    if (current == ServiceControllerStatus.Running) break;
                    await Task.Delay(500);
                }
                if (current != ServiceControllerStatus.Running)
                    throw new InvalidOperationException("The service did not reach Running state. Check Windows Services or repair the RDP-2FA installation.");
            }

            _serviceRunning = true;
            MessageText.Text = "Service is running. Reloading protected account settings…";
            await RefreshStatus();
            if (_status != null)
            {
                StartServiceButton.Visibility = Visibility.Collapsed;
                MessageText.Text = "RDP-2FA service is running; account settings reloaded.";
                MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            }
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            ShowServiceUnavailable(false);
            MessageText.Text = "Starting the service was cancelled. Protected account settings are still unavailable.";
        }
        catch (Exception ex)
        {
            ShowServiceUnavailable(false);
            MessageText.Text = "Could not start the RDP-2FA service: " + ex.Message;
        }
        finally
        {
            if (StartServiceButton.Visibility == Visibility.Visible)
            {
                StartServiceButton.Content = "Start service";
                StartServiceButton.IsEnabled = _serviceInstalled;
            }
        }
    }

    private void SetNetworkControlsEnabled(bool enabled)
    {
        RDPPortBox.IsEnabled = enabled;
        UpdateRDPPortButtonState();
        AllowedIPBox.IsEnabled = enabled;
        UpdateAddAllowedIPButton();
        UpdateCurrentIPButton(enabled);
        AllowedIPsList.IsEnabled = enabled;
        SetButtonAvailability(RemoveAllowedIPButton, enabled && AllowedIPsList.Items.Count > 0,
            !enabled ? "RDP firewall settings are unavailable or still loading." : "Select an allowed IP to remove.");
    }

    private void UpdateCurrentIPButton(bool enabled)
    {
        bool usable = IsUsableIPAddress(_status?.CurrentClientIP);
        bool alreadyAllowed = usable && IsIPAddressAllowed(_status?.CurrentClientIP);
        AddCurrentIPButton.Content = alreadyAllowed ? "Current session IP is already added" : "Use current session IP";
        SetButtonAvailability(AddCurrentIPButton, enabled && usable && !alreadyAllowed,
            !enabled ? "RDP firewall settings are unavailable or still loading." : !usable ? "Windows could not determine a usable current session IP." : "Current session IP is already in the allowed list.");
    }

    private void RDPPort_TextChanged(object sender, TextChangedEventArgs e) => UpdateRDPPortButtonState();

    private void RDPPort_PreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        e.Handled = e.Text.Any(character => character < '0' || character > '9');
    }

    private void RDPPort_Pasting(object sender, DataObjectPastingEventArgs e)
    {
        if (!e.SourceDataObject.GetDataPresent(DataFormats.UnicodeText, true) ||
            !(e.SourceDataObject.GetData(DataFormats.UnicodeText, true) is string pasted) ||
            pasted.Length == 0 || pasted.Any(character => character < '0' || character > '9'))
            e.CancelCommand();
    }

    private bool TryParseRDPPort(out int port)
    {
        string value = RDPPortBox.Text;
        if (value.Length < 4 || value.Length > 5 || value.Any(character => character < '0' || character > '9') ||
            !Int32.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port))
        {
            port = 0;
            return false;
        }
        return port >= 1000 && port <= 65535;
    }

    private void UpdateRDPPortButtonState()
    {
        if (ApplyRDPPortButton == null) return;
        bool canManage = _rdpNetworkLoaded && !_rdpNetworkLoading && _status?.CanManageRDPNetwork == true && _status.RDPFirewallReady && String.IsNullOrWhiteSpace(_status.NetworkError);
        bool validPort = TryParseRDPPort(out int port);
        bool changed = validPort && port != (_status?.RDPPort ?? 0);
        string reason = !_rdpNetworkLoaded ? "RDP port and firewall settings have not finished loading." :
            _rdpNetworkLoading ? "RDP firewall settings are loading." :
            _status?.CanManageRDPNetwork != true ? "Run RDP-2FA as an administrator to manage RDP network settings." :
            !_status.RDPFirewallReady || !String.IsNullOrWhiteSpace(_status.NetworkError) ? (_status.NetworkError ?? "No matching enabled RDP firewall rule is available.") :
            !validPort ? "Enter a port from 1000 to 65535 using four or five digits." :
            !changed ? "The entered port is already the current RDP port." : "";
        SetButtonAvailability(ApplyRDPPortButton, canManage && validPort && changed, reason);
    }

    private void AllowedIP_TextChanged(object sender, TextChangedEventArgs e) => UpdateAddAllowedIPButton();

    private void UpdateAddAllowedIPButton()
    {
        if (AddAllowedIPButton == null) return;
        bool ready = _rdpNetworkLoaded && !_rdpNetworkLoading && _status?.CanManageRDPNetwork == true && _status.RDPFirewallReady && String.IsNullOrWhiteSpace(_status.NetworkError);
        bool valid = TryNormalizeAllowedNetwork(AllowedIPBox.Text, out string address);
        bool duplicate = valid && IsIPAddressAllowed(address);
        string reason = !ready ? (_rdpNetworkLoading ? "RDP firewall settings are loading." : "RDP firewall settings are unavailable. Run as an administrator and load matching rules.") :
            !valid ? "Enter a valid IPv4 or IPv6 address or CIDR subnet (for example, 192.0.2.0/24)." : duplicate ? "This address or subnet is already covered by the allowed list." : "";
        SetButtonAvailability(AddAllowedIPButton, ready && valid && !duplicate, reason);
    }

    private void UpdateSetupButtonStates()
    {
        if (ContinueSetupButton != null)
            SetButtonAvailability(ContinueSetupButton, IsRecoveryFormValid(), "Choose three different recovery questions and enter an answer of at least three characters for each.");
        if (VerifyEnableButton != null)
        {
            bool valid = _pendingSetup && IsRecoveryFormValid() && IsSixDigitCode(GetOtpCode());
            string reason = !_pendingSetup ? "Begin setup and complete recovery configuration first." : !IsRecoveryFormValid() ? "Complete all three distinct recovery questions and answers first." : "Enter all six digits from your authenticator.";
            SetButtonAvailability(VerifyEnableButton, valid, reason);
        }
        if (SaveConsoleButton != null)
        {
            bool available = _status?.Enrolled == true && !_status.RecoveryNeeded && ConsoleCheckBox.IsChecked != _status.ConsoleEnabled;
            SetButtonAvailability(SaveConsoleButton, available, _status?.Enrolled != true || _status.RecoveryNeeded ? "Complete 2FA and recovery setup before changing this setting." : "The console setting has not changed.");
        }
        if (SaveSettingsButton != null)
        {
            bool available = _status?.Enrolled == true && !_status.RecoveryNeeded &&
                ((OtpLimitCombo.SelectedItem is int otp && otp != _status.OTPAttemptLimit) || (RecoveryLimitCombo.SelectedItem is int recovery && recovery != _status.RecoveryAttemptLimit));
            SetButtonAvailability(SaveSettingsButton, available, _status?.Enrolled != true || _status.RecoveryNeeded ? "Complete 2FA and recovery setup before changing attempt limits." : "Change an attempt limit before saving.");
        }
    }

    private bool IsIPAddressAllowed(string? candidate)
    {
        if (!TryNormalizeAllowedNetwork(candidate, out string normalized)) return false;
        return (_status?.AllowedIPs ?? new List<string>()).Any(item =>
            TryNormalizeAllowedNetwork(item, out string allowed) && AllowedNetworkContains(allowed, normalized));
    }

    private async Task RefreshRDPNetworkSettings()
    {
        if (_status?.IsAdministrator != true) return;
        if (_rdpNetworkLoading) return;
        _rdpNetworkLoading = true;
        SetNetworkControlsEnabled(false);
        RDPPortStatusText.Text = "Reading the Windows RDP port and firewall rules…";
        RDPAllowedIPStatusText.Text = "Reading the current session address and allowed IP list…";
        try
        {
            var network = await CoreCall(new CoreRequest { Operation = "rdp_network_status" });
            if (_status == null) return;
            _status.RDPPort = network.RDPPort;
            _status.AllowedIPs = network.AllowedIPs ?? new List<string>();
            _status.CurrentClientIP = network.CurrentClientIP;
            _status.CanManageRDPNetwork = network.CanManageRDPNetwork;
            _status.RDPFirewallReady = network.RDPFirewallReady;
            _status.NetworkError = network.NetworkError;
            _rdpNetworkLoaded = true;
            RDPPortBox.Text = network.RDPPort > 0 ? network.RDPPort.ToString(System.Globalization.CultureInfo.InvariantCulture) : String.Empty;
            AllowedIPsList.ItemsSource = _status.AllowedIPs;
            bool ready = network.CanManageRDPNetwork && network.RDPFirewallReady && String.IsNullOrWhiteSpace(network.NetworkError);
            SetNetworkControlsEnabled(ready);
            if (!String.IsNullOrWhiteSpace(network.NetworkError))
            {
                RDPPortStatusText.Text = network.NetworkError;
                RDPAllowedIPStatusText.Text = network.NetworkError;
            }
            else if (!network.CanManageRDPNetwork)
            {
                RDPPortStatusText.Text = "Run RDP-2FA as an administrator to manage the machine-wide RDP port and firewall settings.";
                RDPAllowedIPStatusText.Text = RDPPortStatusText.Text;
            }
            else if (!network.RDPFirewallReady)
            {
                RDPPortStatusText.Text = "No enabled inbound RDP TCP firewall rule matching the current listener port was found.";
                RDPAllowedIPStatusText.Text = RDPPortStatusText.Text;
            }
            else
            {
                RDPPortStatusText.Text = "Changing the port updates Windows and matching firewall rules, then restarts Remote Desktop Services. Active RDP sessions may disconnect.";
                RDPAllowedIPStatusText.Text = "The suggested address comes from this Windows session. Verify it before restricting access.";
            }
        }
        catch (Exception ex)
        {
            RDPPortStatusText.Text = "Could not read RDP network settings: " + ex.Message;
            RDPAllowedIPStatusText.Text = RDPPortStatusText.Text;
            SetNetworkControlsEnabled(false);
        }
        finally
        {
            _rdpNetworkLoading = false;
            UpdateRDPPortButtonState();
            UpdateAddAllowedIPButton();
            UpdateCurrentIPButton(_rdpNetworkLoaded && _status?.CanManageRDPNetwork == true && _status.RDPFirewallReady && String.IsNullOrWhiteSpace(_status.NetworkError));
        }
    }

    private void GenerateSelfPassword_Click(object sender, RoutedEventArgs e)
    {
        string password = GeneratePassword();
        if (NewPasswordEyeButton.IsChecked == true) NewPasswordVisibleBox.Text = password;
        else NewPasswordBox.Password = password;
        UpdatePasswordActionStates();
    }

    private void SelfPasswordFieldsChanged(object sender, RoutedEventArgs e) => UpdatePasswordActionStates();

    private void CopySelfPassword_Click(object sender, RoutedEventArgs e) => CopyPassword(SelfNewPassword, "New password copied to the clipboard.");

    private void CopyTargetPassword_Click(object sender, RoutedEventArgs e) => CopyPassword(TargetNewPassword, "Generated password copied to the clipboard.");

    private void CopyPassword(string password, string successMessage)
    {
        if (String.IsNullOrEmpty(password)) return;
        try
        {
            Clipboard.SetText(password);
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = successMessage;
        }
        catch (Exception ex) { ShowError("Could not copy the password: " + ex.Message); }
    }

    private void UpdatePasswordActionStates()
    {
        if (CopySelfPasswordButton != null) SetButtonAvailability(CopySelfPasswordButton, !String.IsNullOrEmpty(SelfNewPassword), "Generate or enter a new password before copying it.");
        var selectedUser = UsersGrid?.SelectedItem as ManagedUser;
        if (GenerateTargetPasswordButton != null) SetButtonAvailability(GenerateTargetPasswordButton, selectedUser != null, "Select an enabled local user first.");
        if (TargetPasswordBox != null) TargetPasswordBox.IsEnabled = selectedUser != null;
        if (TargetPasswordVisibleBox != null) TargetPasswordVisibleBox.IsEnabled = selectedUser != null;
        if (TargetPasswordEyeButton != null) TargetPasswordEyeButton.IsEnabled = selectedUser != null;
        if (TargetPasswordConfirmEyeButton != null) TargetPasswordConfirmEyeButton.IsEnabled = selectedUser != null;
        if (TargetPasswordConfirmBox != null) TargetPasswordConfirmBox.IsEnabled = selectedUser != null;
        if (TargetPasswordConfirmVisibleBox != null) TargetPasswordConfirmVisibleBox.IsEnabled = selectedUser != null;
        if (TargetPasswordEyeButton != null)
        {
            TargetPasswordEyeButton.ToolTip = selectedUser == null ? "Select an enabled local user first." : "Show or hide the new password.";
            ToolTipService.SetShowOnDisabled(TargetPasswordEyeButton, true);
        }
        if (TargetPasswordConfirmEyeButton != null)
        {
            TargetPasswordConfirmEyeButton.ToolTip = selectedUser == null ? "Select an enabled local user first." : "Show or hide the confirmation password.";
            ToolTipService.SetShowOnDisabled(TargetPasswordConfirmEyeButton, true);
        }
        if (CopyTargetPasswordButton != null) SetButtonAvailability(CopyTargetPasswordButton, selectedUser != null && !String.IsNullOrEmpty(TargetNewPassword), selectedUser == null ? "Select an enabled local user first." : "Generate or enter a new password before copying it.");
        if (ResetUserPasswordButton != null)
        {
            bool targetReady = selectedUser != null && !String.IsNullOrEmpty(TargetNewPassword) && TargetNewPassword == TargetConfirmPassword;
            string targetReason = selectedUser == null ? "Select an enabled local user first." : String.IsNullOrEmpty(TargetNewPassword) || String.IsNullOrEmpty(TargetConfirmPassword) ? "Enter both password fields." : "The password fields must match.";
            SetButtonAvailability(ResetUserPasswordButton, targetReady, targetReason);
        }
        if (ChangePasswordButton != null)
        {
            bool selfReady = !String.IsNullOrEmpty(SelfCurrentPassword) &&
                !String.IsNullOrEmpty(SelfNewPassword) && !String.IsNullOrEmpty(SelfConfirmPassword) &&
                String.Equals(SelfNewPassword, SelfConfirmPassword, StringComparison.Ordinal);
            string selfReason = String.IsNullOrEmpty(SelfCurrentPassword) ? "Enter your current Windows password." : String.IsNullOrEmpty(SelfNewPassword) || String.IsNullOrEmpty(SelfConfirmPassword) ? "Enter the new password and its confirmation." : "The new password fields must match.";
            SetButtonAvailability(ChangePasswordButton, selfReady, selfReason);
        }
    }

    private static void SetButtonAvailability(Button button, bool enabled, string reason)
    {
        button.IsEnabled = enabled;
        button.ToolTip = enabled ? null : reason;
        ToolTipService.SetShowOnDisabled(button, true);
    }

    private void CurrentPasswordVisibilityChanged(object sender, RoutedEventArgs e) => SetPasswordVisibility(CurrentPasswordBox, CurrentPasswordVisibleBox, CurrentPasswordEyeButton, CurrentPasswordEyeSlash);

    private void NewPasswordVisibilityChanged(object sender, RoutedEventArgs e) => SetPasswordVisibility(NewPasswordBox, NewPasswordVisibleBox, NewPasswordEyeButton, NewPasswordEyeSlash);

    private void ConfirmPasswordVisibilityChanged(object sender, RoutedEventArgs e) => SetPasswordVisibility(ConfirmPasswordBox, ConfirmPasswordVisibleBox, ConfirmPasswordEyeButton, ConfirmPasswordEyeSlash);

    private void SetPasswordVisibility(PasswordBox passwordBox, TextBox visibleBox, ToggleButton eyeButton, System.Windows.Shapes.Path eyeSlash)
    {
        bool show = eyeButton.IsChecked == true;
        if (show)
            visibleBox.Text = passwordBox.Password;
        else
            passwordBox.Password = visibleBox.Text;
        passwordBox.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        visibleBox.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        eyeSlash.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
        UpdatePasswordActionStates();
    }

    private string SelfNewPassword => NewPasswordEyeButton.IsChecked == true ? NewPasswordVisibleBox.Text : NewPasswordBox.Password;
    private string SelfConfirmPassword => ConfirmPasswordEyeButton.IsChecked == true ? ConfirmPasswordVisibleBox.Text : ConfirmPasswordBox.Password;
    private string SelfCurrentPassword => CurrentPasswordEyeButton.IsChecked == true ? CurrentPasswordVisibleBox.Text : CurrentPasswordBox.Password;

    private void ClearSelfPasswordFields()
    {
        CurrentPasswordBox.Clear();
        CurrentPasswordVisibleBox.Clear();
        NewPasswordBox.Clear();
        ConfirmPasswordBox.Clear();
        NewPasswordVisibleBox.Clear();
        ConfirmPasswordVisibleBox.Clear();
        CurrentPasswordEyeButton.IsChecked = false;
        NewPasswordEyeButton.IsChecked = false;
        ConfirmPasswordEyeButton.IsChecked = false;
        UpdatePasswordActionStates();
    }

    private async void ChangePassword_Click(object sender, RoutedEventArgs e)
    {
        string current = SelfCurrentPassword, next = SelfNewPassword;
        if (String.IsNullOrEmpty(current) || String.IsNullOrEmpty(next)) { ShowError("Enter the current and new passwords."); return; }
        if (!String.Equals(next, SelfConfirmPassword, StringComparison.Ordinal)) { ShowError("The new password fields do not match."); return; }
        ChangePasswordButton.IsEnabled = false;
        try
        {
            var result = await CoreCall(new CoreRequest { Operation = "change_password", CurrentPassword = current, NewPassword = next });
            MessageText.Foreground = (Brush)FindResource("SuccessBrush"); MessageText.Text = result.ForcePasswordChange ? "Windows password changed. The application remains restricted because its force-change setting could not be cleared." : "Windows password changed successfully.";
            if (_forcePasswordChange && !result.ForcePasswordChange) await RefreshStatus();
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { current = next = String.Empty; ClearSelfPasswordFields(); UpdatePasswordActionStates(); }
    }

    private static string GeneratePassword()
    {
        const string alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%";
        const int maxAcceptedByte = 256 - (256 % 67);
        var bytes = new byte[16];
        var chars = new char[16];
        using (var rng = RandomNumberGenerator.Create())
        {
            for (int i = 0; i < chars.Length;)
            {
                rng.GetBytes(bytes);
                foreach (byte value in bytes)
                {
                    if (value >= maxAcceptedByte) continue;
                    chars[i++] = alphabet[value % alphabet.Length];
                    if (i == chars.Length) break;
                }
            }
        }
        Array.Clear(bytes, 0, bytes.Length);
        return new string(chars);
    }

    private void GenerateTargetPassword_Click(object sender, RoutedEventArgs e)
    {
        if (!(UsersGrid.SelectedItem is ManagedUser)) return;
        string password = GeneratePassword();
        if (TargetPasswordEyeButton.IsChecked == true) TargetPasswordVisibleBox.Text = password;
        else TargetPasswordBox.Password = password;
        TargetPasswordEyeButton.IsChecked = true;
        UpdatePasswordActionStates();
    }

    private void TargetPasswordFieldsChanged(object sender, RoutedEventArgs e) => UpdatePasswordActionStates();

    private void TargetNewPasswordChanged(object sender, RoutedEventArgs e) => UpdatePasswordActionStates();

    private void TargetPasswordVisibilityChanged(object sender, RoutedEventArgs e) => SetPasswordVisibility(TargetPasswordBox, TargetPasswordVisibleBox, TargetPasswordEyeButton, TargetPasswordEyeSlash);

    private void TargetConfirmPasswordVisibilityChanged(object sender, RoutedEventArgs e) => SetPasswordVisibility(TargetPasswordConfirmBox, TargetPasswordConfirmVisibleBox, TargetPasswordConfirmEyeButton, TargetPasswordConfirmEyeSlash);

    private string TargetNewPassword => TargetPasswordEyeButton.IsChecked == true ? TargetPasswordVisibleBox.Text : TargetPasswordBox.Password;
    private string TargetConfirmPassword => TargetPasswordConfirmEyeButton.IsChecked == true ? TargetPasswordConfirmVisibleBox.Text : TargetPasswordConfirmBox.Password;

    private void ClearTargetPasswordFields()
    {
        TargetPasswordBox.Clear();
        TargetPasswordConfirmBox.Clear();
        TargetPasswordVisibleBox.Clear();
        TargetPasswordConfirmVisibleBox.Clear();
        TargetPasswordEyeButton.IsChecked = false;
        TargetPasswordConfirmEyeButton.IsChecked = false;
        UpdatePasswordActionStates();
    }

    private async void RefreshUsers_Click(object sender, RoutedEventArgs e) => await RefreshUsers();
    private async Task RefreshUsers()
    {
        if (_status?.IsAdministrator != true) return;
        try { var response = await CoreCall(new CoreRequest { Operation = "list_users" }); UsersGrid.ItemsSource = (response.Users ?? new List<ManagedUser>()).Where(user => user.Enabled && !user.BuiltInAdministrator).ToList(); }
        catch (Exception ex) { ShowError(ex.Message); }
    }
    private void UsersGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var user = UsersGrid.SelectedItem as ManagedUser; SelectedUserText.Text = user == null ? "Select an enabled local user." : user.Username + " — 2FA " + user.TwoFactorText;
        ClearTargetPasswordFields();
        SetButtonAvailability(RequireUser2FAButton, user != null && !user.Enrolled,
            user == null ? "Select an enabled local user first." : "This user already has 2FA enrollment.");
        SetButtonAvailability(DisableUser2FAButton, user != null && (user.Enrolled || user.EnrollmentRequired),
            user == null ? "Select an enabled local user first." : "This user has no 2FA enrollment or reminder to clear.");
        if (user == null)
        {
            TargetPasswordEyeButton.ToolTip = TargetPasswordConfirmEyeButton.ToolTip = "Select an enabled local user first.";
            ToolTipService.SetShowOnDisabled(TargetPasswordEyeButton, true);
            ToolTipService.SetShowOnDisabled(TargetPasswordConfirmEyeButton, true);
        }
        else
        {
            TargetPasswordEyeButton.ToolTip = "Show or hide the new password.";
            TargetPasswordConfirmEyeButton.ToolTip = "Show or hide the confirmation password.";
        }
        UpdatePasswordActionStates();
    }
    private async void ResetUserPassword_Click(object sender, RoutedEventArgs e)
    {
        var user = UsersGrid.SelectedItem as ManagedUser; if (user == null) return;
        string targetPassword = TargetNewPassword;
        if (String.IsNullOrEmpty(targetPassword) || targetPassword != TargetConfirmPassword) { ShowError("Enter matching new password values."); return; }
        if (MessageBox.Show("Reset the Windows password for " + user.Username + "?", "Reset user password", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        ResetUserPasswordButton.IsEnabled = false;
        try { await CoreCall(new CoreRequest { Operation = "reset_user_password", TargetUsername = user.Username, NewPassword = targetPassword }); MessageText.Foreground = (Brush)FindResource("SuccessBrush"); MessageText.Text = "Password reset for " + user.Username + "."; }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { targetPassword = String.Empty; ClearTargetPasswordFields(); UpdatePasswordActionStates(); await RefreshUsers(); }
    }
    private async void RequireUser2FA_Click(object sender, RoutedEventArgs e)
    {
        var user = UsersGrid.SelectedItem as ManagedUser; if (user == null) return;
        if (MessageBox.Show("Show " + user.Username + " a recurring 2FA enrollment reminder at sign-in? Password sign-in remains available until enrollment.", "Require 2FA enrollment", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        try { await CoreCall(new CoreRequest { Operation = "require_user_2fa", TargetUsername = user.Username }); MessageText.Foreground = (Brush)FindResource("SuccessBrush"); MessageText.Text = "2FA enrollment reminder enabled for " + user.Username + "."; await RefreshUsers(); }
        catch (Exception ex) { ShowError(ex.Message); }
    }
    private async void DisableUser2FA_Click(object sender, RoutedEventArgs e)
    {
        var user = UsersGrid.SelectedItem as ManagedUser; if (user == null) return;
        if (MessageBox.Show("Disable 2FA and clear any enrollment reminder for " + user.Username + "?", "Disable user 2FA", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try { await CoreCall(new CoreRequest { Operation = "disable_user_2fa", TargetUsername = user.Username }); MessageText.Foreground = (Brush)FindResource("SuccessBrush"); MessageText.Text = "2FA and enrollment reminder cleared for " + user.Username + "."; await RefreshUsers(); }
        catch (Exception ex) { ShowError(ex.Message); }
    }

    private void ConfigureQuestionBoxes(List<QuestionOption> options)
    {
        _questionOptions = options ?? new List<QuestionOption>();
        _refreshingQuestionChoices = true;
        try
        {
            foreach (var box in QuestionBoxes)
            {
                box.ItemsSource = _questionOptions.ToList();
                box.SelectedIndex = -1;
            }
            for (int i = 0; i < Math.Min(3, _questionOptions.Count); i++)
                QuestionBoxes[i].SelectedIndex = i;
        }
        finally { _refreshingQuestionChoices = false; }
        RefreshQuestionChoices();
    }

    private void RefreshQuestionChoices()
    {
        if (_refreshingQuestionChoices || Question1 == null) return;
        _refreshingQuestionChoices = true;
        try
        {
            var boxes = QuestionBoxes;
            var selections = boxes.Select(box => (box.SelectedItem as QuestionOption)?.Id).ToArray();
            for (int i = 0; i < boxes.Length; i++)
            {
                var usedElsewhere = new HashSet<string>(selections.Where((id, index) => index != i).OfType<string>(), StringComparer.Ordinal);
                string? ownSelection = selections[i];
                boxes[i].ItemsSource = _questionOptions.Where(option => !usedElsewhere.Contains(option.Id) || option.Id == ownSelection).ToList();
                boxes[i].SelectedItem = _questionOptions.FirstOrDefault(option => option.Id == ownSelection);
            }
        }
        finally { _refreshingQuestionChoices = false; }
    }

    private void RecoveryQuestionChanged(object sender, SelectionChangedEventArgs e)
    {
        RefreshQuestionChoices();
        RecoveryInputChanged(sender, e);
    }

    private void SelectConfiguredQuestions(List<QuestionOption> configured)
    {
        for (int i = 0; i < Math.Min(configured.Count, QuestionBoxes.Length); i++)
        {
            var options = QuestionBoxes[i].ItemsSource as List<QuestionOption>;
            var match = options?.FirstOrDefault(item => item.Id == configured[i].Id);
            if (match != null) QuestionBoxes[i].SelectedItem = match;
        }
    }

    private void StartPendingSetup(CoreResponse response)
    {
        _pendingSetup = true;
        _migration = response.Migration;
        _setupQr = response.QR;
        _manualSecret = response.ManualSecret;
        RecoveryQuestionsGroup.Visibility = Visibility.Visible;
        ContinueSetupButton.Visibility = Visibility.Visible;
        ContinueSetupButton.IsEnabled = IsRecoveryFormValid();
        CancelAuthenticatorButton.Visibility = Visibility.Visible;
        AuthenticatorInstructions.Text = _migration
            ? "This existing enrollment has no recovery configuration. Add recovery answers, then verify a current code from the existing authenticator."
            : "Recovery answers are ready. " + AuthenticatorAppInstructions;
        AuthenticatorSetupPanel.Visibility = Visibility.Collapsed;
        ClearOtp();
    }

    private bool ValidateRecovery(out QuestionOption[] questions)
    {
        var selected = QuestionBoxes.Select(box => box.SelectedItem as QuestionOption).ToArray();
        if (selected.Any(question => question == null))
        {
            questions = new QuestionOption[0];
            ShowError("Choose all three recovery questions.");
            return false;
        }
        questions = selected.Cast<QuestionOption>().ToArray();
        if (questions.Select(question => question.Id).Distinct(StringComparer.Ordinal).Count() != 3)
        {
            ShowError("Choose three different recovery questions.");
            return false;
        }
        if (AnswerBoxes.Any(answer => answer.Text.Trim().Length < 3))
        {
            ShowError("Each recovery answer must contain at least three characters.");
            return false;
        }
        return true;
    }

    private async void ContinueSetup_Click(object sender, RoutedEventArgs e)
    {
        MessageText.Text = "";
        if (!ValidateRecovery(out _)) return;
        ContinueSetupButton.IsEnabled = false;
        if (!_pendingSetup)
        {
            try
            {
                var response = await CoreCall(new CoreRequest { Operation = "begin" });
                StartPendingSetup(response);
            }
            catch (Exception ex)
            {
                ShowError(ex.Message);
                ContinueSetupButton.IsEnabled = IsRecoveryFormValid();
                return;
            }
        }
        AuthenticatorInstructions.Text = _migration
            ? "Enter a current code from the existing authenticator to finish recovery setup."
            : AuthenticatorAppInstructions + " Then enter its current six-digit code.";
        string? setupQr = _setupQr;
        AuthenticatorSetupPanel.Visibility = Visibility.Visible;
        VerifyEnableButton.Visibility = Visibility.Visible;
        if (setupQr != null && setupQr.Length > 0)
        {
            QrImage.Source = LoadImage(setupQr);
            ManualSecretBox.Text = _manualSecret ?? "";
            QrDetailsPanel.Visibility = Visibility.Visible;
        }
        else
        {
            QrImage.Source = null;
            ManualSecretBox.Text = "";
            QrDetailsPanel.Visibility = Visibility.Collapsed;
        }
        VerifyEnableButton.IsEnabled = false;
        RecoveryStepPage.Visibility = Visibility.Collapsed;
        AuthenticatorStepPage.Visibility = Visibility.Visible;
        Otp1.Focus();
    }

    private void BackToRecovery_Click(object sender, RoutedEventArgs e)
    {
        if (!_pendingSetup) return;
        AuthenticatorStepPage.Visibility = Visibility.Collapsed;
        RecoveryStepPage.Visibility = Visibility.Visible;
        Answer1.Focus();
    }

    private async void VerifyEnable_Click(object sender, RoutedEventArgs e)
    {
        MessageText.Text = "";
        if (!ValidateRecovery(out var questions)) return;
        string code = GetOtpCode();
        if (!IsSixDigitCode(code))
        {
            ShowError("Enter all six digits from your authenticator.");
            return;
        }

        VerifyEnableButton.IsEnabled = false;
        try
        {
            await CoreCall(new CoreRequest
            {
                Operation = "verify",
                Code = code,
                QuestionIds = questions.Select(question => question.Id).ToArray(),
                Answers = AnswerBoxes.Select(answer => answer.Text).ToArray()
            });
            _pendingSetup = false;
            _migration = false;
            foreach (var answer in AnswerBoxes) answer.Clear();
            ClearOtp();
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "2FA is enabled. Recovery answers and authenticator enrollment were saved.";
            await RefreshStatus();
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { VerifyEnableButton.IsEnabled = true; }
    }

    private async void CancelSetup_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_pendingSetup) await CoreCall(new CoreRequest { Operation = "cancel" });
        }
        catch (Exception ex) { ShowError(ex.Message); }
        _pendingSetup = false;
        _migration = false;
        _setupQr = null;
        _manualSecret = null;
        foreach (var answer in AnswerBoxes) answer.Clear();
        ClearOtp();
        AuthenticatorStepPage.Visibility = Visibility.Collapsed;
        RecoveryStepPage.Visibility = Visibility.Visible;
        ContinueSetupButton.Visibility = Visibility.Visible;
        AuthenticatorSetupPanel.Visibility = Visibility.Collapsed;
        await RefreshStatus();
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (_status == null || OtpLimitCombo.SelectedItem == null || RecoveryLimitCombo.SelectedItem == null) return;
        if (MessageBox.Show("Save RDP attempt limits for " + _accountDisplay + "?", "Confirm attempt limits", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        SaveSettingsButton.IsEnabled = false;
        try
        {
            await CoreCall(new CoreRequest
            {
                Operation = "set_limits",
                OTPAttemptLimit = (int)OtpLimitCombo.SelectedItem,
                RecoveryAttemptLimit = (int)RecoveryLimitCombo.SelectedItem
            });
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "RDP attempt limits saved for " + _accountDisplay + ".";
            await RefreshStatus();
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { UpdateSettingsButtons(); }
    }

    private async void SaveConsole_Click(object sender, RoutedEventArgs e)
    {
        if (_status == null) return;
        if (MessageBox.Show("Save console-login protection for " + _accountDisplay + "?", "Confirm console setting", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        SaveConsoleButton.IsEnabled = false;
        try
        {
            await CoreCall(new CoreRequest
            {
                Operation = "set_console",
                ConsoleEnabled = ConsoleCheckBox.IsChecked == true
            });
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "Console-login setting saved for " + _accountDisplay + ".";
            await RefreshStatus();
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { UpdateSettingsButtons(); }
    }

    private async void ApplyRDPPort_Click(object sender, RoutedEventArgs e)
    {
        if (!TryParseRDPPort(out int port))
        {
            ShowError("Enter a numeric RDP port with 4 or 5 digits, from 1000 to 65535.");
            return;
        }
        if (port == _status?.RDPPort) return;
        string warning = "Change the RDP listener port and matching inbound firewall rules to " + port + " and restart Remote Desktop Services? Active RDP sessions may disconnect. Keep this session open and confirm access on the new port before signing out.";
        if (MessageBox.Show(warning, "Change RDP port", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;

        ApplyRDPPortButton.IsEnabled = false;
        try
        {
            var response = await CoreCall(new CoreRequest { Operation = "set_rdp_port", RDPPort = port });
            if (_status != null) _status.RDPPort = response.RDPPort > 0 ? response.RDPPort : port;
            RDPPortBox.Text = (_status?.RDPPort ?? port).ToString(System.Globalization.CultureInfo.InvariantCulture);
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "RDP port and matching firewall rules were updated to " + port + ". Remote Desktop Services restarted; reconnect using the new port.";
            RDPPortStatusText.Text = "RDP listener and firewall rules are set to port " + port + ". Remote Desktop Services restarted.";
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { UpdateRDPPortButtonState(); }
    }

    private async void AddAllowedIP_Click(object sender, RoutedEventArgs e)
    {
        if (!TryNormalizeAllowedNetwork(AllowedIPBox.Text, out string address))
        {
            ShowError("Enter one valid IPv4 or IPv6 address or CIDR subnet, such as 192.0.2.0/24.");
            return;
        }
        var current = (_status?.AllowedIPs ?? new List<string>()).ToList();
        if (current.Any(item => String.Equals(item, address, StringComparison.OrdinalIgnoreCase)))
        {
            ShowError("That address or subnet is already covered by the RDP allow list.");
            return;
        }
        current.Add(address);
        await SaveAllowedIPs(current, "Restrict the matching inbound RDP firewall rules to the listed IP addresses? Connections from other addresses may be blocked.", sender as Button ?? AddAllowedIPButton, "Adding IP…");
    }

    private void AddCurrentIP_Click(object sender, RoutedEventArgs e)
    {
        if (!TryNormalizeIPAddress(_status?.CurrentClientIP, out string address))
        {
            ShowError("Windows could not determine the current session IP address.");
            return;
        }
        AllowedIPBox.Text = address;
        AddAllowedIP_Click(sender, e);
    }

    private async void RemoveAllowedIP_Click(object sender, RoutedEventArgs e)
    {
        if (!(AllowedIPsList.SelectedItem is string selected)) return;
        var remaining = (_status?.AllowedIPs ?? new List<string>())
            .Where(item => !String.Equals(item, selected, StringComparison.OrdinalIgnoreCase)).ToList();
        string warning = remaining.Count == 0
            ? "Remove the final allow-list IP? The original RDP firewall address settings will be restored, which may allow connections from any address."
            : "Remove " + selected + " from the RDP allow list?";
        await SaveAllowedIPs(remaining, warning, sender as Button ?? RemoveAllowedIPButton, "Removing IP…");
    }

    private async Task SaveAllowedIPs(List<string> addresses, string confirmation, Button initiatingButton, string busyLabel)
    {
        if (MessageBox.Show(confirmation, "Change RDP allowed IPs", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        SetButtonBusy(initiatingButton, true, busyLabel);
        foreach (var button in new[] { AddAllowedIPButton, AddCurrentIPButton, RemoveAllowedIPButton }.Where(button => button != initiatingButton))
            SetButtonAvailability(button, false, "An RDP allowed-IP change is in progress.");
        try
        {
            var response = await CoreCall(new CoreRequest { Operation = "set_rdp_allowed_ips", AllowedIPs = addresses.ToArray() });
            if (_status != null) _status.AllowedIPs = response.AllowedIPs ?? addresses;
            AllowedIPsList.ItemsSource = _status?.AllowedIPs ?? addresses;
            AllowedIPBox.Clear();
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "RDP allowed IP settings were updated.";
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally
        {
            SetButtonBusy(initiatingButton, false, busyLabel);
            if (_status != null)
            {
                bool ready = _status.CanManageRDPNetwork && _status.RDPFirewallReady && String.IsNullOrWhiteSpace(_status.NetworkError);
                SetNetworkControlsEnabled(ready);
            }
        }
    }

    private void SetButtonBusy(Button button, bool busy, string busyLabel)
    {
        if (busy)
        {
            if (!_allowedIPButtonContents.ContainsKey(button))
                _allowedIPButtonContents[button] = button.Content;
            var content = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
            content.Children.Add(new ProgressBar { Width = 18, Height = 5, IsIndeterminate = true, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 7, 0) });
            content.Children.Add(new TextBlock { Text = busyLabel, VerticalAlignment = VerticalAlignment.Center });
            button.Content = content;
            button.IsEnabled = false;
            button.ToolTip = "Updating Windows Firewall allowed IPs…";
            ToolTipService.SetShowOnDisabled(button, true);
            return;
        }

        if (_allowedIPButtonContents.TryGetValue(button, out object? originalContent))
        {
            button.Content = originalContent;
            _allowedIPButtonContents.Remove(button);
        }
    }

    private static bool TryNormalizeIPAddress(string? value, out string normalized)
    {
        normalized = String.Empty;
        if (!IPAddress.TryParse(value?.Trim(), out IPAddress? address) || address == null || IPAddress.IsLoopback(address) || address.IsIPv6Multicast)
            return false;
        byte[] bytes = address.GetAddressBytes();
        if (bytes.All(item => item == 0) || (bytes.Length == 4 && bytes[0] == 255 && bytes[1] == 255 && bytes[2] == 255 && bytes[3] == 255))
            return false;
        normalized = address.ToString();
        return true;
    }

    private static bool TryNormalizeAllowedNetwork(string? value, out string normalized)
    {
        normalized = String.Empty;
        string text = value?.Trim() ?? String.Empty;
        int slash = text.IndexOf('/');
        if (slash < 0) return TryNormalizeIPAddress(text, out normalized);
        if (slash == 0 || slash != text.LastIndexOf('/') || slash == text.Length - 1 ||
            !IPAddress.TryParse(text.Substring(0, slash), out IPAddress? address) || address == null ||
            !Int32.TryParse(text.Substring(slash + 1), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out int prefix))
            return false;

        byte[] bytes = address.GetAddressBytes();
        int bits = bytes.Length * 8;
        if (prefix < 1 || prefix > bits) return false;
        int fullBytes = prefix / 8;
        int partialBits = prefix % 8;
        if (partialBits > 0)
            bytes[fullBytes] &= (byte)(0xFF << (8 - partialBits));
        for (int i = fullBytes + (partialBits > 0 ? 1 : 0); i < bytes.Length; i++) bytes[i] = 0;
        var network = new IPAddress(bytes);
        if (!TryNormalizeIPAddress(network.ToString(), out _)) return false;
        normalized = network + "/" + prefix.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return true;
    }

    private static bool AllowedNetworkContains(string allowed, string candidate)
    {
        if (!TryParseAddressNetwork(allowed, out IPAddress? allowedAddress, out int allowedPrefix, out int allowedBits) ||
            !TryParseAddressNetwork(candidate, out IPAddress? candidateAddress, out int candidatePrefix, out int candidateBits) ||
            allowedBits != candidateBits || allowedPrefix > candidatePrefix)
            return false;
        byte[] allowedBytes = allowedAddress!.GetAddressBytes();
        byte[] candidateBytes = candidateAddress!.GetAddressBytes();
        int fullBytes = allowedPrefix / 8;
        int partialBits = allowedPrefix % 8;
        for (int i = 0; i < fullBytes; i++)
            if (allowedBytes[i] != candidateBytes[i]) return false;
        if (partialBits == 0) return true;
        int mask = 0xFF << (8 - partialBits) & 0xFF;
        return (allowedBytes[fullBytes] & mask) == (candidateBytes[fullBytes] & mask);
    }

    private static bool TryParseAddressNetwork(string value, out IPAddress? address, out int prefix, out int bits)
    {
        address = null;
        prefix = 0;
        bits = 0;
        int slash = value.IndexOf('/');
        if (slash < 0)
        {
            if (!IPAddress.TryParse(value, out address) || address == null) return false;
            bits = address.GetAddressBytes().Length * 8;
            prefix = bits;
            return true;
        }
        if (!IPAddress.TryParse(value.Substring(0, slash), out address) || address == null ||
            !Int32.TryParse(value.Substring(slash + 1), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out prefix)) return false;
        bits = address.GetAddressBytes().Length * 8;
        return prefix > 0 && prefix <= bits;
    }

    private static bool IsUsableIPAddress(string? value) => TryNormalizeIPAddress(value, out _);

    private static string DisplayAccountName(string account)
    {
        string name = account.Trim();
        int separator = name.LastIndexOf('\\');
        if (separator >= 0 && separator + 1 < name.Length) name = name.Substring(separator + 1);
        int upnSuffix = name.IndexOf('@');
        if (upnSuffix > 0) name = name.Substring(0, upnSuffix);
        return String.IsNullOrWhiteSpace(name) ? "unavailable" : name;
    }

    private async void Disable2FA_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Disable two-factor protection for " + _accountDisplay + "? RDP and console sign-ins will no longer require an authenticator code.", "Disable 2FA", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        Disable2FAButton.IsEnabled = false;
        try
        {
            await CoreCall(new CoreRequest { Operation = "remove" });
            _pendingSetup = false;
            _migration = false;
            _setupQr = null;
            _manualSecret = null;
            MessageText.Foreground = (Brush)FindResource("SuccessBrush");
            MessageText.Text = "2FA was disabled for " + _accountDisplay + ".";
            await RefreshStatus();
        }
        catch (Exception ex) { ShowError(ex.Message); }
        finally { Disable2FAButton.IsEnabled = true; }
    }

    private void SettingsChanged(object sender, RoutedEventArgs e)
    {
        UpdateSettingsButtons();
    }

    private void SettingsChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateSettingsButtons();
    }

    private void RecoveryInputChanged(object sender, RoutedEventArgs e)
    {
        UpdateSetupButtonStates();
    }

    private bool IsRecoveryFormValid()
    {
        var questions = QuestionBoxes.Select(box => box.SelectedItem as QuestionOption).ToArray();
        return questions.All(question => question != null) &&
            questions.Where(question => question != null).Select(question => question!.Id).Distinct(StringComparer.Ordinal).Count() == 3 &&
            AnswerBoxes.All(answer => answer.Text.Trim().Length >= 3);
    }

    private void OtpInputChanged(object sender, RoutedEventArgs e)
    {
        UpdateSetupButtonStates();
    }

    private void UpdateSettingsButtons()
    {
        if (_loadingSettings) return;
        UpdateSetupButtonStates();
    }

    private void OtpDigit_PreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        e.Handled = e.Text.Length != 1 || !IsAsciiDigit(e.Text[0]);
        if (e.Handled || !(sender is TextBox current)) return;
        current.Text = e.Text;
        var boxes = OtpBoxes;
        int index = Array.IndexOf(boxes, current);
        if (index >= 0 && index < boxes.Length - 1) boxes[index + 1].Focus();
        e.Handled = true;
    }

    private void OtpDigit_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Back || !(sender is TextBox current) || current.Text.Length != 0) return;
        var boxes = OtpBoxes;
        int index = Array.IndexOf(boxes, current);
        if (index > 0)
        {
            boxes[index - 1].Focus();
            boxes[index - 1].SelectAll();
            e.Handled = true;
        }
    }

    private void Otp_Pasting(object sender, DataObjectPastingEventArgs e)
    {
        if (!e.DataObject.GetDataPresent(DataFormats.Text)) { e.CancelCommand(); return; }
        string pasted = Convert.ToString(e.DataObject.GetData(DataFormats.Text)) ?? "";
        string digits = new string(pasted.Where(IsAsciiDigit).ToArray());
        if (digits.Length != 6) { e.CancelCommand(); return; }
        var boxes = OtpBoxes;
        for (int i = 0; i < boxes.Length; i++) boxes[i].Text = digits[i].ToString();
        boxes[5].Focus();
        e.CancelCommand();
    }

    private void Code_PreviewTextInput(object sender, TextCompositionEventArgs e)
    {
        e.Handled = e.Text.Any(character => !IsAsciiDigit(character));
    }

    private string GetOtpCode() => String.Concat(OtpBoxes.Select(box => box.Text));
    private void ClearOtp() { foreach (var box in OtpBoxes) box.Clear(); }
    private static bool IsAsciiDigit(char value) => value >= '0' && value <= '9';
    private static bool IsSixDigitCode(string code) => code != null && code.Length == 6 && code.All(IsAsciiDigit);

    private void ShowError(string message)
    {
        MessageText.Foreground = (Brush)FindResource("ErrorBrush");
        MessageText.Text = message;
    }

    private void MainTabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!Object.ReferenceEquals(e.Source, MainTabs)) return;
        MessageText.Text = "";
        if (MainTabs.SelectedItem == SecurityTab)
        {
            ResetSecurityScroll();
            if (!_rdpNetworkLoaded && _status?.IsAdministrator == true) _ = RefreshRDPNetworkSettings();
        }
        if (MainTabs.SelectedItem == LogsTab) _ = RefreshLogs();
        if (MainTabs.SelectedItem == UsersTab) _ = RefreshUsers();
    }

    private void ResetSecurityScroll()
    {
        Dispatcher.BeginInvoke(DispatcherPriority.ContextIdle, new Action(() =>
        {
            if (MainTabs.SelectedItem == SecurityTab)
            {
                SecurityScrollViewer.ScrollToVerticalOffset(0);
                SecurityScrollViewer.ScrollToHome();
            }
        }));
    }

    private async void RefreshLogs_Click(object sender, RoutedEventArgs e) => await RefreshLogs();

    private async Task RefreshLogs()
    {
        try
        {
            var response = await CoreCall(new CoreRequest { Operation = "logs" });
            var logs = response.Logs ?? new List<AuditEvent>();
            LoginLogsGrid.ItemsSource = logs.Where(item => !String.Equals(item.Source, "Management", StringComparison.OrdinalIgnoreCase)).ToList();
            ActivityLogsGrid.ItemsSource = logs.Where(item => String.Equals(item.Source, "Management", StringComparison.OrdinalIgnoreCase)).ToList();
        }
        catch (Exception ex)
        {
            LoginLogsGrid.ItemsSource = new List<AuditEvent>();
            ActivityLogsGrid.ItemsSource = new List<AuditEvent>();
            ShowError("Could not load audit logs: " + ex.Message);
        }
    }

    private void Website_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        e.Handled = true;
    }

    private static BitmapImage LoadImage(string dataUri)
    {
        int comma = dataUri.IndexOf(',');
        if (comma < 0) throw new InvalidDataException("Invalid QR image data.");
        using (var stream = new MemoryStream(Convert.FromBase64String(dataUri.Substring(comma + 1))))
        {
            var image = new BitmapImage();
            image.BeginInit();
            image.CacheOption = BitmapCacheOption.OnLoad;
            image.StreamSource = stream;
            image.EndInit();
            image.Freeze();
            return image;
        }
    }

    private async Task<CoreResponse> CoreCall(CoreRequest request)
    {
        StackPanel? busyPanel = BusyPanelFor(request.Operation);
        if (busyPanel != null)
        {
            _busyCounts.TryGetValue(busyPanel, out int count);
            _busyCounts[busyPanel] = count + 1;
            BusyTextFor(busyPanel).Text = OperationLabel(request.Operation);
            _operationIndicatorTimer.Stop();
            _operationIndicatorTimer.Start();
        }
        try
        {
            string helper = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "RDP-2FA-Core.exe");
            if (!File.Exists(helper)) throw new FileNotFoundException("The RDP-2FA core helper is missing.", helper);
            var start = new ProcessStartInfo(helper)
            {
                WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(start))
            {
                if (process == null) throw new InvalidOperationException("Could not start the local enrollment core.");
                Task<string> outputTask = process.StandardOutput.ReadToEndAsync();
                Task<string> errorTask = process.StandardError.ReadToEndAsync();
                await process.StandardInput.WriteLineAsync(SerializeRequest(request));
                process.StandardInput.Close();

                Task waitTask = Task.Run(() => process.WaitForExit());
                TimeSpan timeout = request.Operation == "set_rdp_port" ? TimeSpan.FromSeconds(180) : TimeSpan.FromSeconds(30);
                Task completed = await Task.WhenAny(waitTask, Task.Delay(timeout));
                if (completed != waitTask)
                {
                    try { process.Kill(); } catch { }
                    throw new TimeoutException("The protected settings request timed out.");
                }
                await waitTask;
                string output = await outputTask;
                string error = await errorTask;
                if (process.ExitCode != 0 && String.IsNullOrWhiteSpace(output))
                    throw new InvalidOperationException(String.IsNullOrWhiteSpace(error) ? "The enrollment core failed." : "The enrollment core failed.");
                var response = DeserializeResponse(output);
                if (!response.OK) throw new InvalidOperationException(response.Error ?? "The enrollment request failed.");
                return response;
            }
        }
        finally
        {
            if (busyPanel != null && _busyCounts.TryGetValue(busyPanel, out int count))
            {
                count--;
                _busyCounts[busyPanel] = count;
                if (count <= 0) busyPanel.Visibility = Visibility.Collapsed;
                if (_busyCounts.Values.All(value => value <= 0)) _operationIndicatorTimer.Stop();
            }
        }
    }

    private StackPanel? BusyPanelFor(string operation) => operation switch
    {
        "rdp_network_status" or "set_rdp_port" or "set_rdp_allowed_ips" or "set_limits" or "set_console" => SecurityBusyPanel,
        "list_users" or "reset_user_password" or "require_user_2fa" or "disable_user_2fa" => UsersBusyPanel,
        "logs" => LogsBusyPanel,
        "change_password" => PasswordBusyPanel,
        "status" or "begin" or "replace" or "verify" or "cancel" or "remove" => SetupBusyPanel,
        _ => null
    };

    private TextBlock BusyTextFor(StackPanel panel)
    {
        if (panel == SetupBusyPanel) return SetupBusyText;
        if (panel == SecurityBusyPanel) return SecurityBusyText;
        if (panel == UsersBusyPanel) return UsersBusyText;
        if (panel == LogsBusyPanel) return LogsBusyText;
        return PasswordBusyText;
    }

    private static string OperationLabel(string operation) => operation switch
    {
        "status" => "Checking account security status…",
        "rdp_network_status" => "Reading RDP listener and firewall rules…",
        "set_rdp_port" => "Updating port and restarting Remote Desktop Services…",
        "set_rdp_allowed_ips" => "Updating RDP firewall allowed IPs…",
        "logs" => "Loading audit logs…",
        "list_users" => "Reading local Windows users…",
        "change_password" => "Changing Windows password…",
        "reset_user_password" => "Resetting local user password…",
        "require_user_2fa" or "disable_user_2fa" => "Updating user 2FA settings…",
        "begin" or "replace" => "Preparing authenticator setup…",
        "verify" => "Verifying authenticator code…",
        _ => "Saving secure settings…"
    };

    private static string SerializeRequest(CoreRequest request)
    {
        var serializer = new DataContractJsonSerializer(typeof(CoreRequest));
        using (var stream = new MemoryStream())
        {
            serializer.WriteObject(stream, request);
            return Encoding.UTF8.GetString(stream.ToArray());
        }
    }

    private static CoreResponse DeserializeResponse(string json)
    {
        var serializer = new DataContractJsonSerializer(typeof(CoreResponse));
        using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
        return serializer.ReadObject(stream) as CoreResponse ?? throw new InvalidDataException("The local enrollment core returned an invalid response.");
    }
}

[DataContract]
internal sealed class CoreRequest
{
    [DataMember(Name = "operation", EmitDefaultValue = false)] public string Operation { get; set; } = String.Empty;
    [DataMember(Name = "code", EmitDefaultValue = false)] public string? Code { get; set; }
    [DataMember(Name = "question_ids", EmitDefaultValue = false)] public string[]? QuestionIds { get; set; }
    [DataMember(Name = "answers", EmitDefaultValue = false)] public string[]? Answers { get; set; }
    [DataMember(Name = "console_enabled", EmitDefaultValue = false)] public bool ConsoleEnabled { get; set; }
    [DataMember(Name = "console", EmitDefaultValue = false)] public bool Console { get; set; }
    [DataMember(Name = "rdp_otp_attempt_limit", EmitDefaultValue = false)] public int OTPAttemptLimit { get; set; }
    [DataMember(Name = "rdp_recovery_attempt_limit", EmitDefaultValue = false)] public int RecoveryAttemptLimit { get; set; }
    [DataMember(Name = "rdp_port", EmitDefaultValue = false)] public int RDPPort { get; set; }
    [DataMember(Name = "allowed_ips", EmitDefaultValue = false)] public string[]? AllowedIPs { get; set; }
    [DataMember(Name = "current_password", EmitDefaultValue = false)] public string? CurrentPassword { get; set; }
    [DataMember(Name = "new_password", EmitDefaultValue = false)] public string? NewPassword { get; set; }
    [DataMember(Name = "target_username", EmitDefaultValue = false)] public string? TargetUsername { get; set; }
}

[DataContract]
internal sealed class CoreResponse
{
    [DataMember(Name = "ok")] public bool OK { get; set; }
    [DataMember(Name = "error", EmitDefaultValue = false)] public string? Error { get; set; }
    [DataMember(Name = "enrolled", EmitDefaultValue = false)] public bool Enrolled { get; set; }
    [DataMember(Name = "recovery_needed", EmitDefaultValue = false)] public bool RecoveryNeeded { get; set; }
    [DataMember(Name = "migration", EmitDefaultValue = false)] public bool Migration { get; set; }
    [DataMember(Name = "qr", EmitDefaultValue = false)] public string? QR { get; set; }
    [DataMember(Name = "manual_secret", EmitDefaultValue = false)] public string? ManualSecret { get; set; }
    [DataMember(Name = "questions", EmitDefaultValue = false)] public List<QuestionOption>? Questions { get; set; }
    [DataMember(Name = "configured_questions", EmitDefaultValue = false)] public List<QuestionOption>? ConfiguredQuestions { get; set; }
    [DataMember(Name = "console_enabled", EmitDefaultValue = false)] public bool ConsoleEnabled { get; set; }
    [DataMember(Name = "account", EmitDefaultValue = false)] public string? Account { get; set; }
    [DataMember(Name = "rdp_otp_attempt_limit", EmitDefaultValue = false)] public int OTPAttemptLimit { get; set; }
    [DataMember(Name = "rdp_recovery_attempt_limit", EmitDefaultValue = false)] public int RecoveryAttemptLimit { get; set; }
    [DataMember(Name = "rdp_port", EmitDefaultValue = false)] public int RDPPort { get; set; }
    [DataMember(Name = "allowed_ips", EmitDefaultValue = false)] public List<string>? AllowedIPs { get; set; }
    [DataMember(Name = "current_client_ip", EmitDefaultValue = false)] public string? CurrentClientIP { get; set; }
    [DataMember(Name = "can_manage_rdp_network", EmitDefaultValue = false)] public bool CanManageRDPNetwork { get; set; }
    [DataMember(Name = "is_administrator", EmitDefaultValue = false)] public bool IsAdministrator { get; set; }
    [DataMember(Name = "force_password_change", EmitDefaultValue = false)] public bool ForcePasswordChange { get; set; }
    [DataMember(Name = "force_password_change_error", EmitDefaultValue = false)] public string? ForcePasswordChangeError { get; set; }
    [DataMember(Name = "password_changed", EmitDefaultValue = false)] public bool PasswordChanged { get; set; }
    [DataMember(Name = "enrollment_required", EmitDefaultValue = false)] public bool EnrollmentRequired { get; set; }
    [DataMember(Name = "users", EmitDefaultValue = false)] public List<ManagedUser>? Users { get; set; }
    [DataMember(Name = "rdp_firewall_ready", EmitDefaultValue = false)] public bool RDPFirewallReady { get; set; }
    [DataMember(Name = "network_error", EmitDefaultValue = false)] public string? NetworkError { get; set; }
    [DataMember(Name = "logs", EmitDefaultValue = false)] public List<AuditEvent>? Logs { get; set; }
}

[DataContract]
internal sealed class ManagedUser
{
    [DataMember(Name = "username")] public string Username { get; set; } = String.Empty;
    [DataMember(Name = "enabled")] public bool Enabled { get; set; }
    [DataMember(Name = "enrolled")] public bool Enrolled { get; set; }
    [DataMember(Name = "enrollment_required")] public bool EnrollmentRequired { get; set; }
    [DataMember(Name = "built_in_administrator")] public bool BuiltInAdministrator { get; set; }
    public string EnabledText => Enabled ? "Enabled" : "Disabled";
    public string TwoFactorText => Enrolled ? "Enabled" : EnrollmentRequired ? "Required" : "Disabled";
}

[DataContract]
internal sealed class AuditEvent
{
    [DataMember(Name = "time")] public string Time { get; set; } = String.Empty;
    [DataMember(Name = "username")] public string Username { get; set; } = String.Empty;
    [DataMember(Name = "ip")] public string IP { get; set; } = String.Empty;
    [DataMember(Name = "source")] public string Source { get; set; } = String.Empty;
    [DataMember(Name = "method")] public string Method { get; set; } = String.Empty;
    [DataMember(Name = "outcome")] public string Outcome { get; set; } = String.Empty;
    [DataMember(Name = "action", EmitDefaultValue = false)] public string? Action { get; set; }
    [DataMember(Name = "count", EmitDefaultValue = false)] public int Count { get; set; }

    public string DisplayTime
    {
        get
        {
            DateTimeOffset parsed;
            return DateTimeOffset.TryParse(Time, null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out parsed)
                ? parsed.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)
                : Time;
        }
    }

    public string DisplayUsername
    {
        get
        {
            string value = Username ?? String.Empty;
            int slash = value.LastIndexOf('\\');
            if (slash >= 0) value = value.Substring(slash + 1);
            int at = value.IndexOf('@');
            if (at > 0) value = value.Substring(0, at);
            return String.IsNullOrWhiteSpace(value) ? "unavailable" : value;
        }
    }

    public string DisplayPath => String.Equals(Source, "Console", StringComparison.OrdinalIgnoreCase) ? "Console" : "RDP";

    public string LoginOutcome
    {
        get
        {
            string method = String.IsNullOrWhiteSpace(Method) ? "Without OTP" : Method;
            return method + " " + Outcome;
        }
    }
}

[DataContract]
internal sealed class QuestionOption
{
    [DataMember(Name = "id")] public string Id { get; set; } = String.Empty;
    [DataMember(Name = "prompt")] public string Prompt { get; set; } = String.Empty;
}

internal sealed class CodePromptWindow : Window
{
    private readonly TextBox _code = new TextBox { MaxLength = 6, Width = 170, Margin = new Thickness(0, 8, 0, 12) };
    public string Code => _code.Text;

    public CodePromptWindow(string prompt)
    {
        Title = "Confirm 2FA change";
        Width = 390;
        Height = 185;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        Background = Brushes.White;
        Foreground = Brushes.Black;
        var panel = new StackPanel { Margin = new Thickness(18) };
        panel.Children.Add(new TextBlock { Text = prompt, TextWrapping = TextWrapping.Wrap });
        _code.PreviewTextInput += (_, e) => e.Handled = e.Text.Any(character => !Char.IsDigit(character));
        panel.Children.Add(_code);
        var button = new Button { Content = "Continue", Width = 100, HorizontalAlignment = HorizontalAlignment.Right, IsDefault = true };
        button.Click += (_, _) =>
        {
            if (Code.Length == 6 && Code.All(character => character >= '0' && character <= '9')) DialogResult = true;
            else MessageBox.Show(this, "Enter the six-digit authenticator code.", "Invalid code", MessageBoxButton.OK, MessageBoxImage.Information);
        };
        panel.Children.Add(button);
        Content = panel;
    }
}
