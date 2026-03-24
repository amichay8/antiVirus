from pathlib import Path


def getWhatInFolder(path):
    print(f"'{path.name}' is a folder. Here are it's content:")
    for item in path.iterdir():
        if item.is_dir():
            getWhatInFolder(item)
        if item.is_file():
            print(f" - {item.name}")

path = Path("/home/amichay/Desktop")
getWhatInFolder(path)
