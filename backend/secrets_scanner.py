import os

for root, dirs, files in os.walk("sample_project"):
    for file in files:
        print(file)

import re

pattern = r"password\s*=\s*['\"].+?['\"]"

text = 'password = "admin123"'

if re.search(pattern, text, re.IGNORECASE):
    print("Potential hardcoded password found!")


import re

def scan_file(file_path):
    with open(file_path, "r") as file:
        text = file.read()

    pattern = r"password\s*=\s*['\"].+?['\"]"

    if re.search(pattern, text, re.IGNORECASE):
        return {
            "message": "Potential password found",
            "file": file_path
        }

    return None
