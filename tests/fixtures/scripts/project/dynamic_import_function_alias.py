from importlib import import_module as load_module

def run():
    command = input("command: ")
    module = load_module("dynamic_pkg.executor")
    module.execute(command)

run()
