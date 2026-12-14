"""
Regression tests for the ground truth of testprogs/ (binaries + reference JSON in tests/data/testprogs/).

Regenerate after an intended change, then review the diff:
    docker/run.sh scripts/build_testprogs_gt.sh --update-golden
"""
import json
from functools import cache
from pathlib import Path

import pytest

from recfg.gt.resolve import GroundTruth

DATA = Path(__file__).parent / "data" / "testprogs"
CONFIGS = [f"{c}_O{o}" for c in ("gcc", "clang") for o in range(4)]
GOLDEN = sorted(DATA.glob("*/*.gt.json"))


@cache
def gt(config: str, prog: str) -> dict:
    return json.loads(json.dumps(GroundTruth(DATA / config / prog).to_json()))


def edges(g: dict, kind: str) -> list[dict]:
    return [e for e in g["edges"] if e["kind"] == kind]


def function(g: dict, name: str) -> dict:
    return next(f for f in g["functions"] if f["name"] == name)


def in_function(g: dict, name: str, addr: int) -> bool:
    return any(s <= addr < e for s, e in function(g, name)["ranges"])


def test_golden_files_exist():
    assert len(GOLDEN) == 7 * len(CONFIGS)


@pytest.mark.parametrize("path", GOLDEN, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_matches_golden(path):
    assert gt(path.parent.name, path.name.removesuffix(".gt.json")) == json.loads(path.read_text())


@pytest.mark.parametrize("config", CONFIGS)
def test_no_warnings_and_only_startup_code_masked(config):
    for prog in ("cold_split", "indirect", "noreturn", "switch_dense", "switch_sparse", "tailcall", "cpp_virtual"):
        g = gt(config, prog)
        assert g["warnings"] == []
        assert [f["name"] for f in g["functions"] if not f["covered"]] == ["_start"]


@pytest.mark.parametrize("config", CONFIGS)
def test_dispatch_jump_table_has_eight_cases(config):
    g = gt(config, "switch_dense")
    targets = [e["dst"] for e in edges(g, "JUMP_TABLE") if in_function(g, "dispatch", e["src"])]
    assert len(targets) == 8
    assert all(in_function(g, "dispatch", t) for t in targets)


@pytest.mark.parametrize("config", CONFIGS)
def test_sparse_switch_has_no_jump_table(config):
    assert edges(gt(config, "switch_sparse"), "JUMP_TABLE") == []


@pytest.mark.parametrize("config", CONFIGS)
def test_noreturn_is_semantic(config):
    g = gt(config, "noreturn")
    noreturn = {f["name"] for f in g["functions"] if f["noreturn"]}
    assert "die" in noreturn
    assert noreturn & {"fatal_inferred", "fatal_inferred.constprop.0"}  # also at O0
    calls = {e["src"] for e in edges(g, "CALL") if in_function(g, "check", e["src"])}
    returns = {e["src"] for e in edges(g, "CALL_RETURN") if in_function(g, "check", e["src"])}
    assert len(calls - returns) == 3  # die, fatal_inferred, __assert_fail


@pytest.mark.parametrize("config", CONFIGS)
def test_tail_calls_only_from_O2(config):
    g = gt(config, "tailcall")
    tail = edges(g, "TAIL_CALL")
    if config.endswith(("O0", "O1")):
        assert tail == []
    else:
        assert len(tail) == 4  # direct_tail, cond_tail, choose_tail x2


@pytest.mark.parametrize("config", ["gcc_O2", "gcc_O3"])
def test_cold_part_is_intra_procedural(config):
    g = gt(config, "switch_dense")
    assert len(function(g, "dispatch")["ranges"]) == 2
    assert not any(in_function(g, "dispatch", e["src"]) for e in edges(g, "TAIL_CALL"))


@pytest.mark.parametrize("config", CONFIGS)
def test_computed_goto_and_indirect_tail_calls(config):
    g = gt(config, "indirect")
    dispatches = {e["src"] for e in edges(g, "JUMP_TABLE") if in_function(g, "interp", e["src"])}
    itc = [e for e in edges(g, "INDIRECT_TAIL_CALL") if in_function(g, "apply_tail", e["src"])]
    assert len(dispatches) >= 1
    assert len(itc) == (0 if config.endswith(("O0", "O1")) else 1)
