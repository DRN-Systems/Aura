local M = {}

function run(command)
    os.execute(command)
end

M.run = run
PASSWORD = "TEST_ONLY_SECRET_LUA"
return M
