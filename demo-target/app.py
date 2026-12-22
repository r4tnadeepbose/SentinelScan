import subprocess

def run(cmd):
    # insecure: shell=True with user input
    return subprocess.call(cmd, shell=True)

password = "hardcoded_password_123"  # demo
api_key = "AKIAIOSFODNN7EXAMPLE"     # demo fake key pattern

def login(user, pw):
    if pw == password:
        return True
    return False
