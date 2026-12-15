import argparse
import yaml
import json
from typing import Dict, List, Any
from ..utils.vars import LavaPaths
from ..utils.database_types import FnInstrumentation, LavaDatabase


def parse_fundecl(fd: dict):
    ret_type = fd['ret_type']
    params = fd['params']
    if 'extern' in fd:
        ext = fd['extern']
    else:
        ext = None
    return ext, ret_type, params


def check_start_end(x: dict):
    start = x['start']
    end = x['end']
    f1 = start.split(":", 1)[0]
    f2 = end.split(":", 1)[0]
    assert f1 == f2
    return f1, start, end, start == end


class Function:
    def __init__(self, fun: dict):
        self.filename, self.start, self.end, see = check_start_end(fun)
        self.name = fun['name']
        self.extern, self.ret_type, self.params = parse_fundecl(fun['fundecl'])
        self.hasbody = fun['hasbody']
        # Implicit C++ constructors can have a body but only a point location.
        # analysis() skips these non-editable definitions below.


class FnPtrAssign:
    def __init__(self, fpa: dict):
        self.filename, self.start, self.end, see = check_start_end(fpa)
        self.extern, self.ret_type, self.params = parse_fundecl(fpa['fundecl'])
        # this is the value being assigned to the fn ptr, i.e., the RHS
        self.name = fpa['name']
        assert not see


class Call:
    def __init__(self, call: dict):
        # this is the name of the fn called
        self.name = call['name']
        # and this is what fn the call is in
        self.containing_function = call['containing_function']
        self.filename, self.start, self.end, see = check_start_end(call)
        self.fnptr = call['fnptr']
        self.args = call['args']
        self.ret_type = call['ret_type']
        assert not see


def append_to_dict_list(dictionary: Dict[str, List[Any]], key: str, value: Any) -> None:
    if key not in dictionary:
        dictionary[key] = []
    dictionary[key].append(value)


def analysis(output_file: str, inputs: list[str], project_config: dict, ignore_function_pointers: bool = False):
    """
    :param output_file:
    :param inputs:
    :param project_config:
    :param ignore_function_pointers:
    :return:
    """

    # Parse all the .fn files
    fundefs = {}
    prots = {}
    calls = {}
    fpas = {}
    debug = project_config['debug']
    for filename in inputs:
        print(f"FILE [{filename}]")
        with open(filename, 'r') as file:
            yaml_content = yaml.load(file, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
        assert yaml_content is not None, "Missing output file from fninstr"
        for entry in yaml_content:
            record = entry.get('fun', entry.get('call', entry.get('fnPtrAssign')))
            if record is not None and ('start' not in record or 'end' not in record):
                # Clang's implicit operator new/delete declarations have no
                # source range. There is no definition or call site to edit.
                continue
            if record is not None and record['start'] == record['end']:
                # Implicit C++ special members and calls can be represented by
                # a single source point rather than an editable range.
                continue
            if 'fun' in entry:
                fd = Function(entry['fun'])
                if fd.start == fd.end:
                    continue
                if fd.hasbody:
                    append_to_dict_list(fundefs, fd.name, fd)
                else:
                    append_to_dict_list(prots, fd.name, fd)
            elif 'call' in entry:
                call = Call(entry['call'])
                append_to_dict_list(calls, call.name, call)
            elif 'fnPtrAssign' in entry:
                fpa = FnPtrAssign(entry['fnPtrAssign'])
                append_to_dict_list(fpas, fpa.name, fpa)

    export_data = {
        # We only need the keys (function names) for presence checks
        "fundefs": list(fundefs.keys()),
        "fpas": list(fpas.keys()),
        # Map function names to a simple list of strings of their containing functions
        "calls": {
            fn_name: [c.containing_function for c in call_objects]
            for fn_name, call_objects in calls.items()
        }
    }

    """
    First analysis.
    Determine complete set of named function we have seen.
    Four sources of information for this.

    1. Function definitions. We know it's a definition if it contains an implementation (body)
    2. Function declarations (prototype, with return type, and param types)
    3. Function calls.  No fn should be called unless we have a prototype for it?  If we are looking at preprocessed code.
    """
    all_fns = set()
    fns_passed_as_args = {}
    for name in prots.keys():
        all_fns.add(name)
    print(f"{len(all_fns)} fn names in prots")
    for name in fundefs.keys():
        all_fns.add(name)
    print(f"{len(all_fns)} fn names in prots+fundefs")
    for name in calls.keys():
        all_fns.add(name)
    print(f"{len(all_fns)} fn names in prots+fundefs+calls")
    for name in calls.keys():
        # examine args in each of the calls
        # to see if any are passing a function or fn pointer
        for call in calls[name]:
            if not call.args is None:
                for item in call.args:
                    arg = item['arg']
                    if not arg:
                        continue
                    if arg['info'] == "function" and arg['name'] != "None":
                        all_fns.add(arg['name'])
                        append_to_dict_list(fns_passed_as_args, arg['name'], call.name)

    print(f"{len(all_fns)} fn names in prots+fundefs+calls+callargs")


    """
    Second analysis.
    Determine which functions we will instrument. This is a little more
    complicated than determining which are internal functions for which
    we have bodies and which are not. When we say we will instrument a
    function we mean both of the following.
      * Adding lava queries to body (that could later find DUAs or ATPs
        under taint analysis).
      * If we are using data flow, then it also means adding data_flow
        first arg to defn, prototype, and all calls
    When do we instrument a function 'foo'?
    1. Obviously, only if 'foo' has an implementation (body) can it be
       a candidate to be instrumented in the first place.
    2. Say a function 'foo' is a candidate for instrumentation. But
       'foo' is passed, as a parameter, to another function, 'bar'.
       If 'bar' is not a candidate for instrumentation then neither can
       'foo' be since calls to 'foo' from bar can't be instrumented.
       Note that resolving this sort of relation requires recursing.
    3. If a function's body isn't instrumented then calls to that function
       cannot be instrumented with data_flow arg.
    4. Probably we can safely ignore 'extern' since it is often, oddly,
       applied to functions for which we observe a body.
    """
    # When `ignore_functin_pointers` is set, we don't inject dataflow as an argument when a
    # function pointer is called. This needs to match with the same variable
    # in lavaTool/include/MatchFinder.h
    # Note, no tests pass if this is true
    instr_judgement = {}

    # ok to instrument
    OKI = 0
    # don't instrument body
    DIB = 1
    # don't add data flow arg
    DADFA = 2

    for name in all_fns:
        if name in fundefs:
            for fd in fundefs[name]:
                assert fd.hasbody
                instr_judgement[name] = OKI
                if debug:
                    print(f"Instr candidate {name} has body")
                break
        else:
            # we have no fundec for this fn, thus definitely no body.
            # so don't instrument
            instr_judgement[name] = DIB | DADFA
            if debug:
                print(f"Won't instrument {name} (data_flow) since we don't have body")

    instr = set()
    for name in instr_judgement.keys():
        if instr_judgement[name] == 0:
            instr.add(name)

    """
    Make another pass to see if there are any fns passed as args to
    other fns that are, themselves, not instrumental.  Which means
    they, too, cannot tolerate a change in prototypes (data_flow arg).
    """
    for name in instr:
        if name in fns_passed_as_args:
            disposition = OKI
            for called_fn in fns_passed_as_args[name]:
                if not (instr_judgement[called_fn] == OKI):
                    disposition |= DADFA
                    disposition |= DIB
                    break
            # fn is not ok to instrument
            if not disposition is OKI:
                instr_judgement[name] = disposition

    """
    Make another pass to see if there are any fns assigned to fnptrs
    If so, (for now) we won't inject in them since we can't control the
    type of the function pointer
    """
    if ignore_function_pointers:
        for name in fpas:
            instr_judgement[name] |= DADFA | DIB

    # Ok we have a list of instrumental functions.
    # Now, we need to transitively close.
    # If fn1 is un-instrumental, and if contains calls
    # to fn2, then fn2 also cannot be instrumented.
    any_change = True
    while any_change:
        any_change = False
        for called_fn_name in calls.keys():
            if instr_judgement[called_fn_name] is OKI:
                # We 'think' we can instrument called_fn_name
                for call in calls[called_fn_name]:
                    if instr_judgement.get(call.containing_function, DIB | DADFA) != OKI:
                        # ... however, it is called from a function that cant be instrumented
                        # thus it cant really be instrumented.
                        any_change = True
                        print(f"Cant instrument {called_fn_name} because its called from {call.containing_function} which we can't instrument")
                        instr_judgement[called_fn_name] = DIB | DADFA
                        break
        if any_change:
            print("instr_judgement changed. Iterating.")

    ninstr = {}
    for name in instr:
        disp = instr_judgement[name]
        if not disp in ninstr:
            ninstr[disp] = 0
        ninstr[disp] += 1

    for i in range(4):
        if i in ninstr:
            print(f"instrflags={i}: count={ninstr[i]}")

    for name in instr_judgement.keys():
        if instr_judgement[name] == OKI:
            print(f"Instrumenting fun [{name}]")

    banned_functions = project_config.get("df_fn_blacklist", [])
    whitelist = [
        f"NOFILENAME df {name}"
        for name in sorted(instr_judgement)
        if instr_judgement[name] == OKI and name not in banned_functions
    ]
    with open(output_file, "w") as f:
        if whitelist:
            f.write("\n".join(whitelist) + "\n")

    with LavaDatabase(project_config) as db:
        artifact = db.session.query(FnInstrumentation).first()
        if artifact is None:
            artifact = FnInstrumentation()
        artifact.fninstr = "\n".join(whitelist) + ("\n" if whitelist else "")
        artifact.getfns_json = json.dumps(export_data, indent=4)
        db.session.add(artifact)
        db.session.commit()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description='Use output of LavaFnTool to figure out which parts of preproc code to instrument'
    )

    parser.add_argument('-p', '--project', dest="project", action="store", default=None,
                        help="The project name of the LAVA project to read vars.py")
    parser.add_argument('-o', '--output', dest="output", action="store", default=None,
                        help="name of output yaml file containing instrumentation decisions")
    parser.add_argument('-f', '--function', dest="function", action="store_true",
                        help="Set ignore function pointers or not, it is off by default")

    args, input_list = parser.parse_known_args()
    lava_path = LavaPaths(args.project)
    analysis(args.output, input_list, lava_path.config, ignore_function_pointers=args.function)
