import ast
from pathlib import Path
from tempfile import TemporaryDirectory

installer = Path(__file__).resolve().parents[1] / "install.sh"
source = installer.read_text(encoding="utf-8")
probe = "from pathlib import Path" + source.split("from pathlib import Path", 1)[1].split("\nPYTHON", 1)[0]
tree = ast.parse(probe, feature_version=(3, 8))
helpers = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "child_processes"]
scope = {}
exec(compile(ast.Module(body=helpers, type_ignores=[]), str(installer), "exec"), scope)
with TemporaryDirectory() as temp:
    supervisor = Path(temp)
    for thread, children in [("100", ""), ("101", "200 201 "), ("102", "201 202 ")]:
        directory = supervisor / "task" / thread
        directory.mkdir(parents=True)
        (directory / "children").write_text(children, encoding="ascii")
    (supervisor / "task" / "103").mkdir()
    assert scope["child_processes"](supervisor) == {"200", "201", "202"}
print("PASS worker discovery across supervisor threads")
