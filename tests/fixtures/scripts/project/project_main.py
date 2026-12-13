from project_middle import run_command as launch

def dispatch(command):
    launch(command)

payload = input()
dispatch(payload)
