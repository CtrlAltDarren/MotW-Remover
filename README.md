# 🛡️ MotW Security Remover

A lightweight, graphical PowerShell tool to safely scan and remove the "Mark of the Web" (Zone.Identifier) from downloaded files in bulk. 📦

When you download files from the internet, Windows attaches a hidden `Zone.Identifier` data stream to them. This causes the annoying "Windows protected your PC" pop-ups or blocks scripts and macros from running.

 🛑 This tool lets you unblock entire folders safely and easily! ✨

![Screenshot of the MotW Remover App](Docs/MotW%20Remover%20Tool.png)

---

## ❓ Why is this needed?
If you work with files downloaded from the internet, you have probably run into Windows blocking them. 

The biggest headache comes when trying to use **File Explorer's File Preview pane**—instead of showing your file, Windows blocks the preview and throws an annoying security error. This tool lets you instantly unblock folders of files in bulk so you can preview, open, and work with your files without interruptions! 🚀

> ⚠️ **File Explorer Preview Block:**  
> *"The file you are attempting to preview could harm your computer. If you trust the file and the source you received it from, open it to view its contents.."*

![Windows Properties Security Block](Docs/File-Explorer-Preview-Block.png)

---

## 🌟 Key Features
* 🖥️ **Modern GUI:**
  - No clunky PowerShell commands to type—just click and go!
* 📥 **Drag & Drop Support:** 
  - Got a folder to unlock? Just drag it right into the window!
* 🛡️ **Built-in Safety First:** 
  - Keeps your system safe! Prevents accidental scans of root drives (like `C:\`) and limits batch operations to 2,000 files for maximum stability.
* 🚦 **Smooth Three-Stage Process:**
  - Easily track your progress through **Analyse**, **Scan**, and **Fix** steps with clear visual indicators.
* 🎨 **Customizable Branding:** 
  - Want to make it yours? Drop a `banner.jpg` or `logo.jpg` into the folder and watch the app instantly update its style!

---

## 📋 Requirements
* ✅ Windows 10 or Windows 11
* ✅ Windows PowerShell 5.1 (Built into Windows)

## 🚀 How to Use
1. 📥 Download the script folder to your computer.
2. 🚀 Double Click **Click-Me.bat**
3. 📂 Click **Browse** or **Drag & Drop** a folder into the target box.
4. 🔢 Follow the 1-2-3 buttons: Analyse, Scan, and Fix!

![File List View](Docs/MotW%20Files.png)

---

## 🚶 Step-by-Step Walkthrough

### 1. 🔍 Analyse Folder
Select your target folder and run the analysis step to check file counts and safety limits.

![Step 1: Analyse Folder](Docs/MotW-1-Analyse-Folder.png)

### 2. 🔎 Scan for Files with Marker
Scan the analyzed folder to identify exactly how many files are currently blocked by the "Mark of the Web".

![Step 2: Scan for Blocks](Docs/MotW-2-Scan.png)

*If no files are blocked, the tool will let you know scan is not required:*

![Step 2: Scan Not Required](Docs/MotW-2-Scan-Not-Required.png)

### 3. 🛠️ Fix and Unblock
Once the scan is complete, click **Fix** to safely unblock all files in bulk. The tool will display a success message and update the counter. 🎉

![Step 3: Fix Affected Files](Docs/MotW-3-Fix.png)

---

## ⚙️ Technical Details
This tool scans for the hidden NTFS Alternative Data Stream (ADS) named `Zone.Identifier`. When you run the fix:
* 📁 It reads files in the target directory (excluding subdirectories to keep it safe and targeted).
* ⚡ It clears the `Zone.Identifier` stream, unblocking the files instantly without altering file contents.
* 📝 It displays files in the list box for easy tracking:


---

## 📄 License
Distributed under the MIT License. See [LICENSE](LICENSE) for more information. 📜

---

## 📬 Contact
If you have questions, feedback, or feature requests, feel free to reach out at: [MotW-Remover@proton.me](mailto:MotW-Remover@proton.me) ✉️