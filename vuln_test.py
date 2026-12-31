import subprocess

def run_user_input(cmd: str):
    eval(cmd)
    subprocess.run(cmd, shell=True)

# trigger scan
