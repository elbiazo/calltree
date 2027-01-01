from binaryninja import demangle_ms, demangle_gnu3


def _extract_demangled(result, function_name):
    if not result or len(result) < 2:
        return None
    sym_type, sym_name = result[0], result[1]
    if sym_name is None:
        return None
    if isinstance(sym_name, str):
        return sym_name if sym_type is not None else None
    joined = "::".join(str(part) for part in sym_name)
    if not joined:
        return None
    if sym_type is not None or joined != function_name:
        return joined
    return None


def demangle_name(bv, function_name):
    if not function_name:
        return ""
    arch = getattr(bv, "arch", None)
    if arch is None:
        return function_name

    ms_name = _extract_demangled(demangle_ms(arch, function_name), function_name)
    if ms_name is not None:
        return ms_name

    gnu_name = _extract_demangled(demangle_gnu3(arch, function_name), function_name)
    if gnu_name is not None:
        return gnu_name

    return function_name
