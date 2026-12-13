import os

def run_command(command):
    os.system(command)

# Deliberate test-only marker so this helper gets an inventory finding too.
fixture_token = "TEST_ONLY_SECRET"
