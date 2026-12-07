import importlib
import sys
import types

import pytest

from idb.worker import dispatch


def _module(name, **attrs):
    mod = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    return mod


@pytest.fixture
def fake_ida_modules(monkeypatch):
    monkeypatch.setitem(sys.modules, "ida_idaapi", _module("ida_idaapi", BADADDR=-1))
    monkeypatch.setitem(sys.modules, "ida_xref", _module(
        "ida_xref",
        dr_O=1, dr_W=2, dr_R=3, dr_T=4, dr_I=5,
        fl_CF=10, fl_CN=11, fl_JF=12, fl_JN=13, fl_F=14,
    ))
    monkeypatch.setitem(sys.modules, "ida_bytes", _module(
        "ida_bytes",
        BIN_SEARCH_FORWARD=1, BIN_SEARCH_NOSHOW=2,
        next_head=lambda ea, max_ea: -1,
        get_item_size=lambda ea: 1,
        find_bytes=lambda *a, **k: -1,
        find_string=lambda *a, **k: -1,
    ))
    monkeypatch.setitem(sys.modules, "ida_ida", _module(
        "ida_ida", inf_get_max_ea=lambda: 0xFFFFFFFF, inf_get_min_ea=lambda: 0,
    ))
    monkeypatch.setitem(sys.modules, "ida_lines", _module(
        "ida_lines",
        tag_remove=lambda text: text,
        generate_disasm_line=lambda ea, flags=0: "call target",
    ))
    monkeypatch.setitem(sys.modules, "ida_funcs", _module(
        "ida_funcs",
        get_func=lambda ea: types.SimpleNamespace(start_ea=ea, end_ea=ea + 1, flags=0),
        get_func_name=lambda ea: f"sub_{ea:x}",
        FUNC_THUNK=0x1,
    ))
    monkeypatch.setitem(sys.modules, "ida_segment", _module(
        "ida_segment", getseg=lambda ea: None, get_segm_name=lambda seg: "?",
    ))
    monkeypatch.setitem(sys.modules, "ida_name", _module("ida_name", get_name=lambda ea: ""))
    monkeypatch.setitem(sys.modules, "ida_search", _module("ida_search", find_imm=lambda *a, **k: -1, SEARCH_DOWN=1))
    monkeypatch.setitem(sys.modules, "idautils", _module(
        "idautils",
        FuncItems=lambda ea: (),
        XrefsTo=lambda ea: (),
        XrefsFrom=lambda ea: (),
        DataRefsTo=lambda ea: (),
        CodeRefsTo=lambda ea, flow: (),
    ))

    loaded = []

    def load(name):
        full = f"idb.worker.handlers.{name}"
        sys.modules.pop(full, None)
        mod = importlib.import_module(full)
        loaded.append(full)
        return mod

    before = set(dispatch.HANDLERS)
    yield load

    for full in loaded:
        sys.modules.pop(full, None)
    for cmd in set(dispatch.HANDLERS) - before:
        dispatch.HANDLERS.pop(cmd, None)


def test_decompile_defaults_to_bounded_page(fake_ida_modules, monkeypatch):
    disasm = fake_ida_modules("disasm")

    class Func:
        start_ea = 0x401000

    class PseudoLine:
        def __init__(self, line):
            self.line = line

    class Cfunc:
        def get_pseudocode(self):
            return [PseudoLine(f"line {i}") for i in range(310)]

    monkeypatch.setattr(disasm.idahelp, "require_hexrays", lambda msg: None)
    monkeypatch.setattr(disasm.idahelp, "require_func", lambda func: Func())
    monkeypatch.setattr(disasm.idahelp, "safe_decompile", lambda ea: Cfunc())
    monkeypatch.setattr(disasm.ida_funcs, "get_func_name", lambda ea: "main")

    result, meta = disasm.decompile("main")

    assert result["func"] == "main"
    assert len(result["lines"]) == 300
    assert result["lines"][0] == "line 0"
    assert result["lines"][-1] == "line 299"
    assert meta == {"shown": 300, "truncated": True, "next_offset": 300, "total": 310}


def test_decompile_no_decls_omits_local_var_block(fake_ida_modules, monkeypatch):
    disasm = fake_ida_modules("disasm")

    class Func:
        start_ea = 0x401000

    class PseudoLine:
        def __init__(self, line):
            self.line = line

    raw_lines = [
        "int __fastcall main(int a1)",
        "{",
        "  int v1; // eax",
        "  DWORD v2; // [rsp+20h]",
        "",
        "  v1 = a1 + 1;",
        "  return v1;",
        "}",
    ]

    class Cfunc:
        def get_pseudocode(self):
            return [PseudoLine(ln) for ln in raw_lines]

    monkeypatch.setattr(disasm.idahelp, "require_hexrays", lambda msg: None)
    monkeypatch.setattr(disasm.idahelp, "require_func", lambda func: Func())
    monkeypatch.setattr(disasm.idahelp, "safe_decompile", lambda ea: Cfunc())
    monkeypatch.setattr(disasm.ida_funcs, "get_func_name", lambda ea: "main")

    result, meta = disasm.decompile("main", no_decls=True)
    assert result["lines"] == [
        "int __fastcall main(int a1)",
        "{",
        "  v1 = a1 + 1;",
        "  return v1;",
        "}",
    ]
    assert meta == {"shown": 5, "total": 5}


def test_disas_whole_with_count_stays_in_func_mode(fake_ida_modules, monkeypatch):
    disasm = fake_ida_modules("disasm")
    func_items = [0x401000, 0x401004, 0x401008, 0x40100C]
    monkeypatch.setattr(disasm.idahelp, "resolve_mapped", lambda target: 0x401000)
    monkeypatch.setattr(disasm.idautils, "FuncItems", lambda ea: iter(func_items))

    result, meta = disasm.disas("0x401000", count=2, whole=True)
    assert result["mode"] == "func"
    assert [ln["ea"] for ln in result["lines"]] == [0x401000, 0x401004]
    assert meta == {"shown": 2, "truncated": True, "next_offset": 2}


def test_type_resolves_underscore_variants_and_suggests_on_miss(fake_ida_modules, monkeypatch):
    from idb import protocol
    from idb.errors import IdbError

    defined = {"_FOO_STRUCT", "FOO_OTHER"}

    class FakeTinfo:
        def __init__(self):
            self._name = None

        def get_named_type(self, til, name):
            if name in defined:
                self._name = name
                return True
            return False

        def is_union(self): return False
        def is_struct(self): return False
        def is_enum(self): return False
        def is_ptr(self): return False
        def is_func(self): return False
        def is_array(self): return False
        def is_typeref(self): return True
        def get_size(self): return 8
        def __str__(self): return self._name or ""

    fake_til = types.SimpleNamespace(nbases=0)
    names_sorted = sorted(defined)

    def first_named_type(til, flags):
        return names_sorted[0] if names_sorted else None

    def next_named_type(til, cur, flags):
        idx = names_sorted.index(cur) + 1
        return names_sorted[idx] if idx < len(names_sorted) else None

    monkeypatch.setitem(sys.modules, "ida_frame", types.ModuleType("ida_frame"))
    monkeypatch.setitem(sys.modules, "ida_nalt", types.SimpleNamespace(get_tinfo=lambda tif, ea: False))
    monkeypatch.setitem(
        sys.modules,
        "ida_typeinf",
        types.SimpleNamespace(
            tinfo_t=FakeTinfo,
            get_idati=lambda: fake_til,
            get_ordinal_limit=lambda til: len(names_sorted) + 1,
            get_numbered_type_name=lambda til, ordn: names_sorted[ordn - 1],
            NTF_TYPE=1,
            first_named_type=first_named_type,
            next_named_type=next_named_type,
            GUESS_FUNC_FAILED=0,
            guess_tinfo=lambda tif, ea: 0,
        ),
    )

    types_mod = fake_ida_modules("types")
    monkeypatch.setattr(types_mod.idahelp, "resolve_target", lambda target: (_ for _ in ()).throw(IdbError(protocol.NOT_FOUND, "nope")))

    # Variant hit: `FOO_STRUCT` resolves to `_FOO_STRUCT` with warning
    result, meta = types_mod.type_("FOO_STRUCT")
    assert result["name"] == "_FOO_STRUCT"
    assert meta == {"warning": "resolved type 'FOO_STRUCT' as '_FOO_STRUCT'"}

    # Complete miss: suggests similar types containing `foo`
    with pytest.raises(IdbError) as ei:
        types_mod.type_("FOO")
    assert ei.value.code == protocol.NOT_FOUND
    assert "similar types:" in ei.value.message
    assert "_FOO_STRUCT" in ei.value.message
    assert "FOO_OTHER" in ei.value.message


def test_calls_defaults_to_bounded_callers(fake_ida_modules, monkeypatch):
    xrefs = fake_ida_modules("xrefs")

    class Func:
        start_ea = 0x401000

    class Xref:
        type = xrefs.ida_xref.fl_CF

        def __init__(self, frm):
            self.frm = frm
            self.to = 0x401000

    monkeypatch.setattr(xrefs.idahelp, "require_func", lambda func: Func())
    monkeypatch.setattr(xrefs.idahelp, "func_name_at", lambda ea: f"caller_{ea:x}")
    monkeypatch.setattr(xrefs.ida_funcs, "get_func_name", lambda ea: "target")
    monkeypatch.setattr(xrefs.idautils, "XrefsTo", lambda ea: (Xref(0x500000 + i) for i in range(250)))
    monkeypatch.setattr(xrefs.idautils, "FuncItems", lambda ea: ())

    result, meta = xrefs.calls("target")

    assert result["func"] == "target"
    assert len(result["callers"]) == 200
    assert result["callees"] == []
    assert result["callers"][0]["ea"] == 0x500000
    assert result["callers"][-1]["ea"] == 0x500000 + 199
    assert meta == {"shown": 200, "truncated": True, "next_offset": 200}


def test_ctx_row_survives_address_with_no_disasm_line(fake_ida_modules, monkeypatch):
    """IDA records a dr_O xref to the refinfo base of every `dd rva X` item, and that
    base (the PE header) is usually unmapped: generate_disasm_line returns null there
    and tag_remove rejects a null, which used to abort the whole listing."""
    xrefs = fake_ida_modules("xrefs")

    class Xref:
        type = xrefs.ida_xref.dr_O

        def __init__(self, to):
            self.frm = 0x1401BD46C
            self.to = to

    monkeypatch.setattr(
        sys.modules["ida_lines"], "generate_disasm_line",
        lambda ea, flags=0: None if ea == 0x140000000 else "dd rva RegistryCallback")
    monkeypatch.setattr(sys.modules["ida_bytes"], "is_mapped",
                        lambda ea: ea != 0x140000000, raising=False)
    monkeypatch.setattr(xrefs.idahelp, "resolve_target", lambda addr: 0x1401BD46C)
    monkeypatch.setattr(xrefs.idahelp, "func_name_at", lambda ea: None)
    monkeypatch.setattr(xrefs.idautils, "XrefsFrom",
                        lambda ea: iter([Xref(0x140000000), Xref(0x140098690)]))

    result, _ = xrefs.xrefs(0x1401BD46C, direction="from")

    assert [r["ea"] for r in result["data"]] == [0x140000000, 0x140098690]
    assert [r["insn"] for r in result["data"]] == ["<unmapped>", "dd rva RegistryCallback"]
