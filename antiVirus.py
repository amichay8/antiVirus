from pathlib import Path
import threading
import time
import requests
import tkinter as tk
from tkinter import filedialog

virustotalapikey = "MY_API_KEY"

class AntivirusGUI:

    def __init__(self, root):
        self.root = root
        self.root.title("Anti Virus")
        self.root.iconphoto(True, tk.PhotoImage(file="icon.png"))
        self.root.configure(bg="#0084d1")

        self.folderPath = ""

        self.label = tk.Label(root, text="Select a folder to scan",
            bg="#0084d1",
            fg="white")
        self.label.pack()

        self.selectButton = tk.Button(
            root,
            text="Select Folder",
            command=self.selectFolder,
            bg="#0084d1",
            fg="white"
        )
        self.selectButton.pack()

        self.scanButton = tk.Button(
            root,
            text="Scan",
            command=self.startScan,
            bg="#0084d1",
            fg="white"
        )
        self.scanButton.pack()

        self.output = tk.Text(root, height=15, width=60,
            bg="#0084d1",
            fg="white",
            insertbackground="white"
        )
        self.output.pack()

    def selectFolder(self):
        self.folderPath = filedialog.askdirectory()
        self.output.insert(tk.END,
            f"Selected folder: {self.folderPath}\n"
        )

    def startScan(self):

        if not self.folderPath:

            self.output.insert(
                tk.END,
                "No folder selected.\n"
            )

            return

        thread = threading.Thread(
            target=self.scanFolder
        )

        thread.start()


    def scanFolder(self):

        path = Path(self.folderPath)

        self.output.insert(
            tk.END,
            "\nScanning started...\n"
        )

        getWhatInFolder(path, self.output)

        self.output.insert(
            tk.END,
            "\nScan finished.\n"
        )

def scanFile(filePath):
    analysisID = scanFileRequest(filePath)
    if analysisID:
        return getReport(analysisID)
    return "Upload failed."
    

def scanFileRequest(filePath):
    virustotalapiurl = "https://www.virustotal.com/api/v3/files"

    headers = {
        "accept": "application/json",
        "x-apikey": virustotalapikey
    }

    with open(filePath, "rb") as file_to_upload:
        files = {"file": (filePath.name, file_to_upload)}
        response = requests.post(virustotalapiurl, files=files, headers=headers)

    response.raise_for_status()
    return response.json()['data']['id']

def getReport(scanID):
    virustotalapiurl = f"https://www.virustotal.com/api/v3/analyses/{scanID}"    
    
    headers = {
        "x-apikey": virustotalapikey
    }
    while True:
        response = requests.get(virustotalapiurl, headers=headers)
        response.raise_for_status()
        result = response.json()
                
        status = result['data']['attributes']['status']
                
        if status == "completed":
            stats = result['data']['attributes']['stats']
            return f"Results: {stats['malicious']} malicious, {stats['undetected']} undetected."

        time.sleep(15)

def getWhatInFolder(path, outputBox):
    outputBox.insert(
        tk.END,
        f"\nScanning folder: {path.name}\n"
    )
    items = list(path.iterdir())

    for i, item in enumerate(items):
        if i > 0:
            time.sleep(15)
        
        if item.is_dir():
            getWhatInFolder(item, outputBox)

        elif item.is_file():
            if i > 0: 
                outputBox.insert(
                    tk.END,
                    f"\n"
                )
            outputBox.insert(
                tk.END,
                f"Scanning file: {item.name}\n"
            )
            report = scanFile(item)
            outputBox.insert(
                tk.END,
                report
            )

root = tk.Tk()

app = AntivirusGUI(root)

root.mainloop()