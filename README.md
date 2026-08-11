# 🛡️ Mark of the Web (MotW) Remover

A simple Windows tool for unblocking trusted downloaded files and restoring previews in **Windows File Explorer**.

Windows adds **Mark of the Web (MotW)** metadata, also called `Zone.Identifier`, to files downloaded from the internet. This can block File Explorer previews and cause security prompts in Windows and Microsoft Office.

MotW Remover finds these blocked files in a selected folder and safely unblocks the files you trust.

## 📋 Requirements

- Windows 10 or Windows 11
- Windows PowerShell 5.1 (included with Windows)
- No administrator permissions required
- Access to the files you want to process

## ▶️ Run the Tool

1. Open the `MOTW Tool` folder.
2. Double-click `Click-Me.bat`.
3. Wait for the MotW Security Remover window to open.

![Open the tool by clicking Click-Me](Images/OpenTool-1-ClickMe.png)

The launcher opens the MotW Security Remover window.

![MotW Remover launcher and application window](Images/OpenTool-1-SelectFolder.png)

## 📊 1. Analyse Folder

Select the **1. Analyse Folder** button.

The tool looks through the selected folder and counts its files and subfolders. This makes sure the folder is not too large to process. **Nothing is changed in this step.**

When the analysis is complete, the **2. Check Files** button becomes available.

![Step 1 folder analysis completed](Images/step-1.png)

## 🔍 2. Check Files

Select the **2. Check Files** button.

The tool looks for files that Windows has marked as downloaded from the internet. The result shows how many marked files were found. **Nothing is removed or changed in this step.**

If marked files are found, the **3. Fix Files** button becomes available.

![Step 2 file check completed](Images/step-2.png)

Review the number of marked files before continuing. This example found four.

## 🔓 3. Fix Files

For files you trust, select the **3. Fix Files** button to unblock them.

The tool removes the internet security mark from the files found in Step 2. It does not change the contents of those files. The result shows how many files were successfully unblocked.

![Step 3 files successfully unblocked](Images/step-3.png)

You can now close the tool and try the files again. File previews that MotW was blocking may now appear in Windows File Explorer.

## 🛡️ Built-in Safety

- ✅ No administrator permissions are needed.
- 🔍 Steps 1 and 2 only analyse and check files. They do not change anything.
- 🎯 Step 3 processes only files identified during Step 2.
- 💾 File contents stay unchanged; only the MotW metadata is removed.
- 📁 Root drives such as `C:\` or `G:\` are protected from scanning. Select a folder inside the drive instead.
- 📦 Folders are limited to 2,000 files to keep each run manageable.
- 🔐 Files and folders that your account cannot access are safely skipped.

This message appears when a root drive is selected:

![Root-drive protection message](Images/root-drive.png)

## 🛠️ Information for IT Administrators

- Built with Windows Forms and Windows PowerShell 5.1.
- Runs as the signed-in user and does not require administrator permissions.
- Scans the selected folder and its subfolders, up to a limit of 2,000 files.
- Analysis and checking are read-only operations.
- Detects MotW through the NTFS `Zone.Identifier` data stream.
- Uses `Unblock-File` only on files identified during the check.
- Removes MotW metadata without changing the contents of the file.
- Skips inaccessible items and continues processing the remaining files.
- `Click-Me.bat` uses `-NoProfile -ExecutionPolicy Bypass` only for the launched process.

## 🎨 Optional Branding

Add `banner.jpg` or `logo.jpg` to the `MOTW Tool` folder to customize the app. If neither file is present, the Windows shield is used.

## 📄 License

Released under the [MIT License](LICENSE).
