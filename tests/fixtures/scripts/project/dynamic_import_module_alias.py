import importlib as il

def run():
    command = input("command: ")
    module = il.import_module("dynamic_pkg.executor")
    module.execute(command)

run()
