import importlib as il
import os

def run():
    module_name = input("module: ")
    module = il.import_module(module_name)
    module.execute("argument")
    os.system(module_name)

run()
