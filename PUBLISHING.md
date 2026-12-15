# Publishing SafeGate on safegatedigital.com (no coding needed)

You need a free GitHub account (github.com) and control of the safegatedigital.com domain
(wherever you bought it). Total time: about 30 minutes.

## 1. Put the project on GitHub
1. Sign in to GitHub, click **+ > New repository**, name it `safegate`, keep it **Public**, create it.
2. Click **uploading an existing file**, drag in everything from this folder
   (including the hidden `.github` folder and the `website/fonts` folder), and click
   **Commit changes**. If your computer hides `.github`, use GitHub Desktop and add the whole folder.

## 2. Build the Windows installer
1. Open the repository's **Actions** tab. If asked, click **I understand my workflows, enable them**.
2. Choose **Build SafeGate for Windows > Run workflow**. After ~3 minutes it turns green.
3. Open the finished run and download the **SafeGateSetup** artifact. Unzip it and test
   `SafeGateSetup.exe` on a Windows PC first (see the checklist below).

## 3. Release it so the website's download button works
1. On the repository page click **Releases > Create a new release**.
2. In **Choose a tag** type `v1.2.0` and choose "Create new tag". Click **Publish release**.
   Pushing the tag starts the build again and attaches `SafeGateSetup.exe` and its checksum
   to the release automatically (wait a few minutes, then refresh).

## 4. Put the website on safegatedigital.com (free)
1. Open `website/index.html` in a text editor and replace every `YOUR-USERNAME` with your GitHub
   user name (it appears six times).
2. Host the `website` folder. Pick one:
   - **Netlify:** app.netlify.com/drop, drag in the `website` folder, then
     **Domain management > Add a domain** and enter `safegatedigital.com`. Netlify shows the
     exact DNS records to add at your domain registrar.
   - **Cloudflare Pages:** create a project, upload the `website` folder, then
     **Custom domains > Set up a custom domain**. If the domain's DNS is on Cloudflare it
     configures itself.
   - **GitHub Pages:** in the repository, **Settings > Pages**, deploy from the branch and set the
     folder to `/website` (the included `CNAME` file already says safegatedigital.com), then
     add the DNS records GitHub lists. Tick **Enforce HTTPS**.
3. At your registrar, add the DNS records your host shows (usually an `A`/`ALIAS` record for
   `safegatedigital.com` and a `CNAME` for `www`). It can take from a few minutes to a day to start
   working. HTTPS is issued automatically.
4. Keep these files together in the folder you upload: `index.html`, `favicon.png`, `og.png`,
   `CNAME`, `robots.txt`, `sitemap.xml` and the `fonts` folder.

## Before you tell people about it
- **Test on a real Windows 10/11 PC first.** The installer, scheduled task, DNS changes and
  the browser image policy were developed and tested on Linux with simulated Windows steps. A
  real run on Windows is the final check. Use a spare machine or virtual machine if you can.
  Checklist:
  1. Install with **Strict**. Restart Chrome/Edge. Confirm images no longer load, and that
     `chrome://policy` / `edge://policy` lists `DefaultImagesSetting = 2`.
  2. Visit a blocked adult domain: it should fail to load.
  3. Open the panel (desktop shortcut), switch images off and on, add a site to the allowed list,
     and confirm that site shows images after a browser restart.
  4. Restart Windows and confirm SafeGate is still active.
  5. Uninstall from the app and confirm images, DNS and the desktop shortcut are restored.
- **Expect a Windows SmartScreen warning.** The app isn't code-signed. A signing certificate
  costs roughly $100-400 a year and removes most of the warning. Some antivirus programs also
  flag apps built with PyInstaller. Submit the file to the vendor as a false positive if that
  happens. The website already explains the warning and offers a checksum and the source code.
- Keep the "What it can't do" section on the site. It sets honest expectations.
- You are distributing software that changes people's network and browser settings: keep it open
  source and don't add tracking.
