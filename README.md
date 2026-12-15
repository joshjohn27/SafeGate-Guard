# SafeGate

A free, open-source, password-protected website filter for Windows, built to help men find
freedom from pornography and sexual immorality. Double-click to install. No terminal, no
account, no subscription. Website: https://safegatedigital.com

SafeGate runs a small DNS filter on your computer and points Windows at it. Every website
lookup passes through four checks (allow-list, adult block-lists and keywords, then
CleanBrowsing's free Family DNS filter). Settings are locked behind a password, it starts with
Windows, and a watchdog restarts it and puts its settings back if they are changed.

**Strict mode** goes further: it tells Chrome, Edge and Brave (through browser policy) not to
show *any* image. Sites on the allow-list can still show images.

## What's in this project

| Path | What it is |
|---|---|
| `safegate_app.py` | The point-and-click setup wizard and manager (becomes `SafeGateSetup.exe`) |
| `safegate.py` | The filter engine, image blocking, control panel and command-line tool |
| `website/` | The download website for safegatedigital.com (static, with self-hosted fonts) |
| `.github/workflows/build.yml` | Builds `SafeGateSetup.exe` automatically on GitHub |
| `assets/` | App icon |
| `PUBLISHING.md` | Step-by-step guide to build, release and host the site on your domain |

## For users

1. Download `SafeGateSetup.exe`, open it and choose **Yes** at the Windows prompt.
2. Follow the four steps: welcome, choose a password (ideally one a friend or partner keeps),
   choose **Strict** (adult sites + all images) or **Standard** (adult sites), install.
3. Restart your browser so image blocking starts.
4. Use the **SafeGate Panel** desktop shortcut (http://localhost:8787) to pause the filter,
   allow a site, turn image blocking on or off, or see blocked attempts. Re-open the app to
   uninstall.

## Image blocking (strict mode)

- Works through the `DefaultImagesSetting` browser policy for **Chrome, Edge, Brave and
  Chromium** (Windows registry; policy files on Linux). Allow-listed sites are exempt through
  `ImagesAllowedForUrls`.
- Re-applied every 15 seconds, lifted while protection is paused or off, and removed on
  uninstall. The browser shows "managed by your organization" while it is active.
- **Not covered:** Firefox, Opera and Vivaldi (they have no such policy), videos, and apps that
  draw their own images. macOS isn't supported yet. The setup wizard detects Firefox/Opera/Vivaldi
  and tells the user.
- Command line: `safegate.py images on` / `off` (off needs the password) / `status`.

## For developers

Run from source (Python 3.8+, standard library only):

    python safegate_app.py                 # GUI (needs admin on Windows)
    python safegate.py status              # command line
    python safegate.py --help

Test safely without touching your system settings:

    SAFEGATE_HOME=/tmp/sg SAFEGATE_PORT=5353 SAFEGATE_WEB_PORT=8787 \
      SAFEGATE_POLICY_ROOT=/tmp/sgpolicy python safegate.py run --no-dns

Build the Windows installer locally on a Windows PC:

    pip install pyinstaller
    pyinstaller --onefile --windowed --name SafeGateSetup --icon assets/safegate.ico safegate_app.py

## Honest limitations

- **An administrator can remove it.** The password protects SafeGate's controls, not Windows.
  For real accountability, use a standard (non-admin) account day to day and have someone else
  hold the SafeGate and administrator passwords.
- **VPNs, Tor and hard-coded IP addresses skip DNS filtering.**
- **Without strict mode it blocks sites, not individual images** on sites that are allowed.
- **No filter is perfect, and a filter is not counseling.**
- If the service is stopped, DNS points at a dead address, so the internet stops until it
  restarts (within a minute on Windows). This is deliberate: it fails closed.
- Forgot the password? There is no reset. An administrator can remove SafeGate by hand:
  in an Administrator PowerShell run

      Unregister-ScheduledTask -TaskName SafeGate -Confirm:$false
      Get-CimInstance Win32_Process | Where-Object CommandLine -like '*SafeGate*run*' | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
      Get-NetAdapter | Set-DnsClientServerAddress -ResetServerAddresses
      Remove-Item -Recurse -Force C:\ProgramData\SafeGate
      foreach ($k in 'Google\Chrome','Microsoft\Edge','BraveSoftware\Brave','Chromium') { Remove-ItemProperty "HKLM:\SOFTWARE\Policies\$k" -Name DefaultImagesSetting -ErrorAction SilentlyContinue; Remove-Item "HKLM:\SOFTWARE\Policies\$k\ImagesAllowedForUrls" -Recurse -ErrorAction SilentlyContinue }

## Privacy

No accounts, analytics or servers of its own. Blocked attempts are logged only on your computer.
Lookups that pass the checks go to CleanBrowsing's DNS service; the block-list is downloaded
from GitHub. The website uses self-hosted fonts, so visitors' browsers don't contact Google.

## Licenses

SafeGate: MIT (see `LICENSE`). Website fonts Young Serif and Hanken Grotesk: SIL Open Font
License 1.1 (see `website/fonts/`).
