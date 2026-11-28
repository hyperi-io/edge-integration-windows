<#
.SYNOPSIS
Save the Group Policy Management, Active Directory and Event Viewer screens that docs/wef-manual.md shows.

.DESCRIPTION
Runs on a domain controller holding the GPOs New-HyperiWefGpo.ps1 created, in an interactive, elevated session.
The lab runs it as C:\hyperi-capture\run.ps1 through the HyperI-Capture scheduled task. Each screen is saved
whole as a PNG, and a failure is logged and skips that screen only.

.PARAMETER OutputFolder
Where the PNG files and log.txt go.

.PARAMETER Prefix
The GPO name prefix New-HyperiWefGpo.ps1 was given.

.PARAMETER OrganizationalUnit
A top-level OU both GPOs are linked to, for the rollout screen.

.PARAMETER Only
Save just these screens, by file name without .png.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputFolder = (Join-Path $PSScriptRoot 'out'),
    [string]$Prefix = 'HyperI',
    [string]$OrganizationalUnit = 'WEF test',
    [string[]]$Only
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type -Namespace HyperI -Name Native -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int width, int height, bool repaint);
[DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string className, string title);
[DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hWnd);
[DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, int[] rect);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr hWnd, System.Text.StringBuilder text, int size);
public static string GetCaption(IntPtr hWnd) { var text = new System.Text.StringBuilder(256); GetWindowText(hWnd, text, 256); return text.ToString(); }
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(int flags, int dx, int dy, int data, IntPtr extra);
[DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr hWnd, int attribute, int[] rect, int size);
'@
Add-Type -ReferencedAssemblies Accessibility -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using Accessibility;
namespace HyperI {
    public static class Msaa {
        delegate bool EnumProc(IntPtr hwnd, IntPtr lParam);
        [DllImport("user32.dll")]
        static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr lParam);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetClassName(IntPtr hwnd, StringBuilder name, int size);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int size);
        [DllImport("user32.dll")]
        static extern bool EnumWindows(EnumProc proc, IntPtr lParam);
        [DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr hwnd);
        public static IntPtr FindTop(string prefix) {
            // A visible top-level window whose title starts with prefix, owned windows included.
            IntPtr found = IntPtr.Zero;
            EnumWindows(delegate(IntPtr hwnd, IntPtr lParam) {
                StringBuilder caption = new StringBuilder(256);
                GetWindowText(hwnd, caption, 256);
                if (IsWindowVisible(hwnd) && caption.ToString().StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { found = hwnd; return false; }
                return true;
            }, IntPtr.Zero);
            return found;
        }
        public static IntPtr[] FindChildren(IntPtr parent, string className, string text) {
            // Child windows of a class, and with a caption when text is given, ignoring the & of an access key.
            List<IntPtr> found = new List<IntPtr>();
            EnumChildWindows(parent, delegate(IntPtr hwnd, IntPtr lParam) {
                StringBuilder name = new StringBuilder(256);
                StringBuilder caption = new StringBuilder(256);
                GetClassName(hwnd, name, 256);
                GetWindowText(hwnd, caption, 256);
                if (name.ToString() == className && (text == null || caption.ToString().Replace("&", "") == text)) { found.Add(hwnd); }
                return true;
            }, IntPtr.Zero);
            return found.ToArray();
        }
        [DllImport("oleacc.dll")]
        static extern int AccessibleObjectFromWindow(IntPtr hwnd, uint id, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out object accessible);
        static IAccessible Get(IntPtr hwnd) {
            Guid iid = new Guid("618736E0-3C3D-11CF-810C-00AA00389B71");
            object accessible;
            Marshal.ThrowExceptionForHR(AccessibleObjectFromWindow(hwnd, 0xFFFFFFFC, ref iid, out accessible));
            return (IAccessible)accessible;
        }
        public static string[] Rows(IntPtr hwnd) {
            IAccessible a = Get(hwnd);
            List<string> rows = new List<string>();
            for (int i = 1; i <= a.accChildCount; i++) {
                string level = "";
                try { level = a.get_accValue(i); } catch (Exception) { }
                try { rows.Add(i + "\t" + level + "\t" + a.get_accState(i) + "\t" + a.get_accName(i)); } catch (Exception) { }
            }
            return rows.ToArray();
        }
        [DllImport("user32.dll")]
        static extern IntPtr SendMessage(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);
        public static string[] Children(IntPtr hwnd, int parent) {
            // Walks the tree view's item handles in display order and maps each to its MSAA id, because MSAA ids aren't in that order.
            const int GetNextItem = 0x110A, ToAccId = 0x112B, ToTreeItem = 0x112A;
            IAccessible a = Get(hwnd);
            List<string> rows = new List<string>();
            IntPtr item = parent == 0
                ? SendMessage(hwnd, GetNextItem, (IntPtr)0, IntPtr.Zero)
                : SendMessage(hwnd, GetNextItem, (IntPtr)4, SendMessage(hwnd, ToTreeItem, (IntPtr)parent, IntPtr.Zero));
            while (item != IntPtr.Zero) {
                int i = (int)SendMessage(hwnd, ToAccId, item, IntPtr.Zero);
                rows.Add(i + "\t\t" + a.get_accState(i) + "\t" + a.get_accName(i));
                item = SendMessage(hwnd, GetNextItem, (IntPtr)1, item);
            }
            return rows.ToArray();
        }
        [DllImport("oleacc.dll")]
        static extern int AccessibleChildren(IAccessible parent, int start, int count, [Out] object[] children, out int obtained);
        public static int[] Locate(IntPtr hwnd, string name, int role) {
            // The screen rectangle (left, top, width, height) of the first accessible object under the window with
            // this name and role, for controls with no window of their own, such as the tabs of the Advanced
            // Security Settings dialog. Null when there is none.
            Guid iid = new Guid("618736E0-3C3D-11CF-810C-00AA00389B71");
            object window;
            Marshal.ThrowExceptionForHR(AccessibleObjectFromWindow(hwnd, 0, ref iid, out window));
            return Locate((IAccessible)window, name, role, 0);
        }
        static int[] Locate(IAccessible parent, string name, int role, int depth) {
            if (depth > 15) { return null; }
            int count = parent.accChildCount;
            if (count == 0) { return null; }
            object[] children = new object[count];
            int obtained;
            if (AccessibleChildren(parent, 0, count, children, out obtained) != 0) { return null; }
            for (int i = 0; i < obtained; i++) {
                IAccessible child = children[i] as IAccessible;
                IAccessible owner = child ?? parent;
                object id = child != null ? (object)0 : children[i];
                try {
                    if (owner.get_accName(id) == name && Convert.ToInt32(owner.get_accRole(id)) == role) {
                        int left, top, width, height;
                        owner.accLocation(out left, out top, out width, out height, id);
                        return new int[] { left, top, width, height };
                    }
                    if (child != null) {
                        int[] found = Locate(child, name, role, depth + 1);
                        if (found != null) { return found; }
                    }
                }
                catch (Exception) { }
            }
            return null;
        }
        public static void Select(IntPtr hwnd, int id) { Get(hwnd).accSelect(3, id); }
        public static void Toggle(IntPtr hwnd, int id) { Get(hwnd).accDoDefaultAction(id); }
    }
}
'@

$Automation = [Windows.Automation.AutomationElement]
$Scope = [Windows.Automation.TreeScope]
$ControlType = [Windows.Automation.ControlType]

function Write-CaptureLog {
    param([string]$Message)
    Add-Content -LiteralPath (Join-Path $OutputFolder 'log.txt') -Value "$((Get-Date).ToString('HH:mm:ss')) $Message"
}

function Wait-Element {
    # Polls for the first element under Parent that Test accepts, because consoles fill their trees after they open.
    param($Parent, [Windows.Automation.TreeScope]$Within, [scriptblock]$Test, [int]$Seconds = 30, [string]$What)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $seen = $Parent.FindAll($Within, [Windows.Automation.Condition]::TrueCondition)
        foreach ($item in $seen) {
            if (& $Test $item) { return $item }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $names = @($seen | Select-Object -First 15 | ForEach-Object { "$($_.Current.ControlType.ProgrammaticName -replace 'ControlType\.')='$($_.Current.Name)'" })
    Save-Screen 'failed'
    throw "Not found within $Seconds s: $What. Saw: $($names -join ', ')"
}

function Open-Console {
    # Starts a console and returns its main window, found by title because eventvwr.msc hands over to a new mmc.exe.
    param([string]$FilePath, [string[]]$ArgumentList, [string]$Title, [int]$Width = 1240)
    if ($ArgumentList) { Start-Process -FilePath $FilePath -ArgumentList $ArgumentList | Out-Null }
    else { Start-Process -FilePath $FilePath | Out-Null }
    $window = Wait-Element -Parent $Automation::RootElement -Within $Scope::Children -What $Title -Test { param($e) $e.Current.Name -like $Title }
    $handle = [IntPtr]$window.Current.NativeWindowHandle
    [HyperI.Native]::ShowWindow($handle, 9) | Out-Null
    [HyperI.Native]::MoveWindow($handle, 40, 40, $Width, 760, $true) | Out-Null
    [HyperI.Native]::SetForegroundWindow($handle) | Out-Null
    $window
}

function Get-Pane {
    # The console's visible scope tree or result list, as a window handle for MSAA: UI Automation shows MMC's tree with no items.
    param($Window, [Windows.Automation.ControlType]$Type)
    $class = if ($Type -eq $ControlType::Tree) { 'SysTreeView32' } else { 'SysListView32' }
    $deadline = (Get-Date).AddSeconds(30)
    $hidden = (Get-Date).AddSeconds(5)
    do {
        $all = @([HyperI.Msaa]::FindChildren([IntPtr]$Window.Current.NativeWindowHandle, $class, $null))
        $pane = @($all | Where-Object { [HyperI.Native]::IsWindowVisible($_) })
        # A console whose node shows its own page may hide its list, so take a hidden one after a few seconds.
        if (-not $pane -and (Get-Date) -gt $hidden) { $pane = $all }
        if (-not $pane) { Start-Sleep -Milliseconds 500 }
    } while (-not $pane -and (Get-Date) -lt $deadline)
    if (-not $pane) { throw "No $class" }
    $pane[0]
}

function Get-Row {
    # Each visible row of a tree or list: its MSAA child id, tree level, state flags and name.
    param([IntPtr]$Handle, [int]$Parent = -1)
    $lines = if ($Parent -ge 0) { [HyperI.Msaa]::Children($Handle, $Parent) } else { [HyperI.Msaa]::Rows($Handle) }
    foreach ($line in $lines) {
        $id, $level, $state, $name = $line -split "`t", 4
        [pscustomobject]@{ Id = [int]$id; Level = $(if ($level -match '^\d+$') { [int]$level } else { 0 }); State = [int]$state; Name = "$name".Trim() }
    }
}

function Select-TreePath {
    # Expands each named node in turn under the console's tree and selects the last. Names take -like wildcards.
    param($Window, [string[]]$Path)
    $tree = Get-Pane -Window $Window -Type $ControlType::Tree
    $parent = 0
    foreach ($name in $Path) {
        $deadline = (Get-Date).AddSeconds(30)
        $tries = 0
        do {
            $rows = @(Get-Row $tree -Parent $parent)
            $row = $rows | Where-Object Name -like $name | Select-Object -First 1
            if (-not $row) {
                # A node MMC hasn't filled yet: open it again, then open the child from the result pane as a double-click would.
                $tries++
                if ($tries -eq 4) { try { [HyperI.Msaa]::Toggle($tree, $parent) } catch { Write-CaptureLog "  $name has no expand action" } }
                if ($tries -eq 8) {
                    $list = Get-Pane -Window $Window -Type $ControlType::List
                    $item = Get-Row $list | Where-Object Name -like $name | Select-Object -First 1
                    if ($item) { [HyperI.Msaa]::Toggle($list, $item.Id); Write-CaptureLog "  opened $name from the result pane" }
                }
                Start-Sleep -Milliseconds 500
            }
        } while (-not $row -and (Get-Date) -lt $deadline)
        if (-not $row) {
            Save-Screen 'failed'
            throw "Not found: $name. Children: $(($rows | ForEach-Object Name) -join ', ')"
        }
        $parent = $row.Id
        [HyperI.Msaa]::Select($tree, $parent)
        if ($name -ne $Path[-1] -and -not ($row.State -band 0x200)) { [HyperI.Msaa]::Toggle($tree, $parent) }
        Start-Sleep -Milliseconds 700
        Write-CaptureLog "  $($row.Name) id $parent state $('{0:x}' -f $row.State), children $(@(Get-Row $tree -Parent $parent).Count)"
    }
}

function Resize-ScopePane {
    # Drags the splitter right of the scope tree, so node names show whole.
    param($Window, [int]$Width = 340)
    $r = New-Object int[] 4
    [HyperI.Native]::GetWindowRect((Get-Pane -Window $Window -Type $ControlType::Tree), $r) | Out-Null
    $r = [pscustomobject]@{ Left = $r[0]; Top = $r[1]; Right = $r[2] }
    $x = $r.Right + 2
    $y = $r.Top + 60
    [HyperI.Native]::SetCursorPos($x, $y) | Out-Null
    [HyperI.Native]::mouse_event(0x2, 0, 0, 0, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 200
    [HyperI.Native]::SetCursorPos([int]$r.Left + $Width, $y) | Out-Null
    Start-Sleep -Milliseconds 200
    [HyperI.Native]::mouse_event(0x4, 0, 0, 0, [IntPtr]::Zero)
    [HyperI.Native]::SetCursorPos(1900, 1060) | Out-Null
}

function Select-Tab {
    # Switches to the named tab of whichever tab control in the window has one. Returns whether it found it.
    param([IntPtr]$Handle, [string]$Name)
    $seen = @()
    foreach ($tabs in [HyperI.Msaa]::FindChildren($Handle, 'SysTabControl32', $null)) {
        $rows = @(Get-Row $tabs)
        $seen += $rows.Name
        $tab = $rows | Where-Object Name -eq $Name | Select-Object -First 1
        if ($tab) {
            [HyperI.Msaa]::Toggle($tabs, $tab.Id)
            Start-Sleep -Milliseconds 700
            return $true
        }
    }
    # A tab with no window of its own, clicked where MSAA says it is, because it ignores its default action.
    $r = [HyperI.Msaa]::Locate($Handle, $Name, 0x25)
    if ($r) {
        [HyperI.Native]::SetForegroundWindow($Handle) | Out-Null
        [HyperI.Native]::SetCursorPos($r[0] + [int]($r[2] / 2), $r[1] + [int]($r[3] / 2)) | Out-Null
        [HyperI.Native]::mouse_event(0x2, 0, 0, 0, [IntPtr]::Zero)
        [HyperI.Native]::mouse_event(0x4, 0, 0, 0, [IntPtr]::Zero)
        [HyperI.Native]::SetCursorPos(1900, 1060) | Out-Null
        Start-Sleep -Milliseconds 700
        return $true
    }
    Write-CaptureLog "  no $Name tab, saw: $($seen -join ', ')"
    $false
}

function Wait-Window {
    # A window by the start of its title, such as a property sheet a console opened. UI Automation lists an owned
    # window under its owner, so this asks Win32 instead.
    param([string]$Title, [int]$Seconds = 30)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $handle = [HyperI.Msaa]::FindTop($Title)
        if ($handle -eq [IntPtr]::Zero) { Start-Sleep -Milliseconds 500 }
    } while ($handle -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline)
    if ($handle -eq [IntPtr]::Zero) { Save-Screen 'failed'; throw "No window titled $Title within $Seconds s" }
    $handle
}

function Invoke-Button {
    # Sends the button's page the BN_CLICKED a click raises. Posted, because a button that opens a modal dialog
    # would hold SendMessage until it closed, and BM_CLICK is lost while the dialog isn't active.
    param([IntPtr]$Dialog, [string]$Caption)
    $deadline = (Get-Date).AddSeconds(10)
    do {
        $button = @([HyperI.Msaa]::FindChildren($Dialog, 'Button', $Caption) | Where-Object { [HyperI.Native]::IsWindowVisible($_) })
        if (-not $button) { Start-Sleep -Milliseconds 500 }
    } while (-not $button -and (Get-Date) -lt $deadline)
    if (-not $button) {
        $shown = @([HyperI.Msaa]::FindChildren($Dialog, 'Button', $null) | Where-Object { [HyperI.Native]::IsWindowVisible($_) } | ForEach-Object { [HyperI.Native]::GetCaption($_) })
        throw "No visible button: $Caption. Visible: $($shown -join ', ')"
    }
    $id = [HyperI.Native]::GetDlgCtrlID($button[0])
    [HyperI.Native]::PostMessage([HyperI.Native]::GetParent($button[0]), 0x111, [IntPtr]$id, $button[0]) | Out-Null
}

function Open-ListItem {
    # Opens a result-pane row as a double-click does.
    param($Window, [string]$Name)
    $list = Get-Pane -Window $Window -Type $ControlType::List
    $row = Get-Row $list | Where-Object Name -like $Name | Select-Object -First 1
    if (-not $row) { throw "Not in the list: $Name" }
    [HyperI.Msaa]::Select($list, $row.Id)
    [HyperI.Msaa]::Toggle($list, $row.Id)
}

function Open-PropertySheet {
    # Opens the selected scope node's property sheet with Alt+Enter.
    param([IntPtr]$Tree, [string]$Title)
    [HyperI.Native]::SetForegroundWindow($Tree) | Out-Null
    [Windows.Forms.SendKeys]::SendWait('%{ENTER}')
    Wait-Window $Title
}

function Invoke-MenuItem {
    # Opens a console menu by its access key and picks an item from the popup by name.
    param($Window, [string]$Menu, [string]$Item)
    [HyperI.Native]::SetForegroundWindow([IntPtr]$Window.Current.NativeWindowHandle) | Out-Null
    [Windows.Forms.SendKeys]::SendWait("%$Menu")
    $deadline = (Get-Date).AddSeconds(10)
    do { $popup = [HyperI.Native]::FindWindow('#32768', $null); Start-Sleep -Milliseconds 300 } while ($popup -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline)
    $row = Get-Row $popup | Where-Object { ($_.Name -replace '&') -like "$Item*" } | Select-Object -First 1
    if (-not $row) { [Windows.Forms.SendKeys]::SendWait('{ESC}{ESC}'); throw "No menu item: $Item" }
    [HyperI.Msaa]::Toggle($popup, $row.Id)
    Start-Sleep -Seconds 1
}

function Close-Window {
    param([IntPtr]$Handle)
    [HyperI.Native]::PostMessage($Handle, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
    Start-Sleep -Milliseconds 500
}

function Format-ResultView {
    # Picks the Standard view under a GPME result pane, and sizes each result column to its contents.
    param($Window, [switch]$Standard)
    if ($Standard) { Select-Tab -Handle ([IntPtr]$Window.Current.NativeWindowHandle) -Name 'Standard' | Out-Null }
    $list = Get-Pane -Window $Window -Type $ControlType::List
    $header = [HyperI.Native]::SendMessage($list, 0x101F, [IntPtr]::Zero, [IntPtr]::Zero)
    $columns = [int][HyperI.Native]::SendMessage($header, 0x1200, [IntPtr]::Zero, [IntPtr]::Zero)
    for ($i = 0; $i -lt $columns; $i++) { [HyperI.Native]::SendMessage($list, 0x101E, [IntPtr]$i, [IntPtr](-2)) | Out-Null }
}

function Select-ListItem {
    # Selects the result-pane row whose name matches and scrolls it into view.
    param($Window, [string]$Name)
    $list = Get-Pane -Window $Window -Type $ControlType::List
    $deadline = (Get-Date).AddSeconds(30)
    do {
        $row = Get-Row $list | Where-Object Name -like $Name | Select-Object -First 1
        if (-not $row) { Start-Sleep -Milliseconds 500 }
    } while (-not $row -and (Get-Date) -lt $deadline)
    if (-not $row) { throw "Not in the list: $Name" }
    [HyperI.Msaa]::Select($list, $row.Id)
    [HyperI.Native]::SendMessage($list, 0x1013, [IntPtr]($row.Id - 1), [IntPtr]::Zero) | Out-Null
}

function Save-Element {
    # Saves a window, cut to its top Height pixels when given, so a docs picture holds the part a step names.
    param($Element, [IntPtr]$Handle, [string]$Name, [int]$Height)
    Start-Sleep -Milliseconds 1500
    if ($Element) { $Handle = [IntPtr]$Element.Current.NativeWindowHandle }
    # A window's visible frame, from DWM, because GetWindowRect takes in the invisible resize border.
    $r = New-Object int[] 4
    if ([HyperI.Native]::DwmGetWindowAttribute($Handle, 9, $r, 16) -ne 0 -or $r[2] -le $r[0]) { throw "No frame for window $Handle" }
    $tall = $r[3] - $r[1]
    if ($Height -gt 0 -and $Height -lt $tall) { $tall = $Height }
    $bitmap = New-Object Drawing.Bitmap(($r[2] - $r[0]), $tall)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($r[0], $r[1], 0, 0, $bitmap.Size)
        $bitmap.Save((Join-Path $OutputFolder "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
    Write-CaptureLog "saved $Name"
}

function Save-Screen {
    # The whole screen, to show what a console looked like when a step failed.
    param([string]$Name)
    $bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bitmap = New-Object Drawing.Bitmap($bounds.Width, $bounds.Height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen(0, 0, 0, 0, $bitmap.Size)
        $bitmap.Save((Join-Path $OutputFolder "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

function Close-Console {
    # Closes the console so it keeps view settings such as Advanced Features, and ends it if it hasn't gone in 5 seconds.
    param($Window)
    $process = Get-Process -Id $Window.Current.ProcessId -ErrorAction SilentlyContinue
    if (-not $process) { return }
    Close-Window ([IntPtr]$Window.Current.NativeWindowHandle)
    if (-not $process.WaitForExit(5000)) { $process.Kill() }
}

function Invoke-Screen {
    param([string]$Name, [scriptblock]$Body)
    if ($selected -and $Name -notin $selected) { return }
    try { & $Body }
    catch { Write-CaptureLog "FAILED $Name at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" }
}

$selected = $Only
New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
# A full run replaces the screens and log. -Only replaces just the screens it names.
$stale = if ($selected) { $selected | ForEach-Object { "$_.png" } } else { '*.png', 'log.txt' }
foreach ($file in $stale) { Remove-Item -Path (Join-Path $OutputFolder $file) -Force -ErrorAction SilentlyContinue }
[HyperI.Native]::ShowWindow([HyperI.Native]::GetConsoleWindow(), 0) | Out-Null
Write-CaptureLog "user $env:USERDOMAIN\$env:USERNAME"

$domain = [DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
$forest = $domain.Forest.Name
$dn = 'DC=' + ($domain.Name -split '\.' -join ',DC=')
$dc = $domain.FindDomainController().Name
$gpo = @{}
foreach ($kind in 'audit policy', 'WEF client') {
    $found = ([adsisearcher]"(&(objectClass=groupPolicyContainer)(displayName=$Prefix $kind))").FindOne()
    if ($found) { $gpo[$kind] = $found.Properties['adspath'][0] -replace '^LDAP://[^/]+/', 'LDAP://' }
}

foreach ($screen in @(
        @{ Name = 'gpmc-gpos'; Node = 'Group Policy Objects'; Height = 330 }
        @{ Name = 'gpmc-linked'; Node = $OrganizationalUnit; Height = 330 }
    )) {
    Invoke-Screen $screen.Name {
        $window = Open-Console -FilePath 'gpmc.msc' -Title 'Group Policy Management'
        try {
            Resize-ScopePane -Window $window
            Select-TreePath -Window $window -Path 'Group Policy Management', "Forest: $forest", 'Domains', $domain.Name, $screen.Node
            Format-ResultView -Window $window
            Save-Element -Element $window -Name $screen.Name -Height $screen['Height']
        }
        finally { Close-Console $window }
    }
}

$editor = @(
    @{ Name = 'audit-import'; Gpo = 'audit policy'; Path = 'Policies', 'Windows Settings', 'Security Settings', 'Advanced Audit Policy Configuration', 'Audit Policies', 'Logon/Logoff' }
    @{ Name = 'audit-force'; Gpo = 'audit policy'; Path = 'Policies', 'Windows Settings', 'Security Settings', 'Local Policies', 'Security Options'; Row = 'Audit: Force audit policy subcategory*'; Height = 330 }
    @{ Name = 'audit-startup'; Gpo = 'audit policy'; Path = 'Policies', 'Windows Settings', 'Scripts (Startup/Shutdown)'; Open = 'Startup'; Dialog = 'Startup Properties'; Tab = 'PowerShell Scripts' }
    @{ Name = 'client-manager'; Gpo = 'WEF client'; Path = 'Policies', 'Administrative Templates*', 'Windows Components', 'Event Forwarding'; Row = 'Configure target Subscription Manager' }
    @{ Name = 'client-group'; Gpo = 'WEF client'; Path = 'Preferences', 'Control Panel Settings', 'Local Users and Groups'; Height = 287 }
    @{ Name = 'client-service'; Gpo = 'WEF client'; Path = 'Preferences', 'Control Panel Settings', 'Services'; Height = 287 }
    @{ Name = 'client-registry'; Gpo = 'WEF client'; Path = 'Preferences', 'Windows Settings', 'Registry'; Height = 287 }
)
foreach ($screen in $editor) {
    Invoke-Screen $screen.Name {
        if (-not $gpo[$screen.Gpo]) { throw "No GPO named $Prefix $($screen.Gpo)" }
        $window = Open-Console -FilePath 'gpme.msc' -ArgumentList "/gpobject:`"$($gpo[$screen.Gpo])`"" -Title 'Group Policy Management Editor'
        try {
            Resize-ScopePane -Window $window
            Select-TreePath -Window $window -Path (@("$Prefix $($screen.Gpo)*", 'Computer Configuration') + $screen.Path)
            Format-ResultView -Window $window -Standard
            if ($screen.Contains('Row')) { Select-ListItem -Window $window -Name $screen.Row }
            if ($screen.Contains('Open')) {
                Open-ListItem -Window $window -Name $screen.Open
                $dialog = Wait-Window $screen.Dialog
                if (-not (Select-Tab -Handle $dialog -Name $screen.Tab)) { throw "No $($screen.Tab) tab" }
                Save-Element -Handle $dialog -Name $screen.Name
                Close-Window $dialog
            }
            else { Save-Element -Element $window -Name $screen.Name -Height $screen['Height'] }
        }
        finally { Close-Console $window }
    }
}

Invoke-Screen 'aduc-auditing' {
    $window = Open-Console -FilePath 'dsa.msc' -Title 'Active Directory Users and Computers'
    try {
        $tree = Get-Pane -Window $window -Type $ControlType::Tree
        Select-TreePath -Window $window -Path 'Active Directory Users and Computers*', $domain.Name
        $properties = Open-PropertySheet -Tree $tree -Title "$($domain.Name) Properties"
        Write-CaptureLog '  properties open'
        if (-not (Select-Tab -Handle $properties -Name 'Security')) {
            # The Security tab shows only with View, Advanced Features on.
            Close-Window $properties
            Invoke-MenuItem -Window $window -Menu 'v' -Item 'Advanced Features'
            Write-CaptureLog '  advanced features on'
            Select-TreePath -Window $window -Path 'Active Directory Users and Computers*', $domain.Name
            $properties = Open-PropertySheet -Tree $tree -Title "$($domain.Name) Properties"
            if (-not (Select-Tab -Handle $properties -Name 'Security')) { throw 'No Security tab with Advanced Features on' }
        }
        Write-CaptureLog '  security tab'
        Invoke-Button -Dialog $properties -Caption 'Advanced'
        Write-CaptureLog '  advanced clicked'
        $advanced = Wait-Window 'Advanced Security Settings for '
        if (-not (Select-Tab -Handle $advanced -Name 'Auditing')) { throw 'No Auditing tab' }
        Start-Sleep -Seconds 2
        Save-Element -Handle $advanced -Name 'aduc-auditing'
        Close-Window $advanced
        Close-Window $properties
    }
    finally { Close-Console $window }
}

Invoke-Screen 'forwarding-log' {
    $window = Open-Console -FilePath 'eventvwr.msc' -ArgumentList '/c:Microsoft-Windows-Forwarding/Operational' -Title 'Event Viewer' -Width 1700
    try { Save-Element -Element $window -Name 'forwarding-log' -Height 420 }
    finally { Close-Console $window }
}

Write-CaptureLog "done, $dc, $dn"
