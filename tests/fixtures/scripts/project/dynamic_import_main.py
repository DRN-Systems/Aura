import importlib

module = importlib.import_module("dynamic_pkg.executor")
command = input()
module.execute(command)
