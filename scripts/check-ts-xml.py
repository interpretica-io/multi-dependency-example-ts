#!/usr/bin/env python3
"""Check the TRC database and the package.xml files of a TE test suite.

The Tester reads conf/trc.xml and every package.xml before it runs the
first test. When one of these files breaks a rule of the TE parser, the
Tester stops and runs NO tests, and the reason is visible only deep in the
raw TE log. This check applies the same rules as the TE parser
(lib/trc/db_io.c and engine/tester/config_parse.c), before the build and
before the run, and tells you the file, the line and the fix.

Usage:
    check-ts-xml.py [SUITE_DIR]
    check-ts-xml.py --trc conf/trc.xml --package NAME/package.xml ...

With SUITE_DIR (default: the current directory) the check finds
conf/trc.xml (and every other TRC database under conf/) and every
package.xml of the suite by itself.

Exit status:
    0  all files are valid (warnings can be present)
    1  at least one error: the Tester will not run this suite
    2  the check itself cannot run (bad arguments, nothing to check)

Only the Python 3 standard library is used.
"""

import argparse
import os
import re
import sys
import xml.parsers.expat

XI_NS = "http://www.w3.org/2001/XInclude"
NS_SEP = "}"

TRC_RESULTS = ("PASSED", "FAILED", "SKIPPED", "UNSPEC", "FAKED")
TRC_TEST_TYPES = ("package", "session", "script")
BOOLEANS = ("true", "false", "1", "0")
TRACK_CONF = ("yes", "barf", "barf_nohistory", "yes_nohistory", "no",
              "silent", "nohistory", "silent_nohistory", "sync")
HANDDOWN = ("none", "children", "descendants")
BUILTIN_TYPES = ("boolean",)

SKIP_DIRS = {".git", "build", "ext-repos", "reports", "tmp", "workspace",
             "node_modules", "meson-logs", "inst", "te_ws"}

TRC_NO_RUN = ("The Tester cannot load the TRC database, so it runs NO "
              "tests: the run ends at once with RUN_STATUS=ERROR and an "
              "empty result.")
PKG_NO_RUN = ("The Tester cannot read the package tree, so it runs NO "
              "tests: the run ends at once with RUN_STATUS=ERROR and an "
              "empty result.")


# --------------------------------------------------------------------------
# XML tree with line numbers
# --------------------------------------------------------------------------

class Node:
    """An XML node: an element, a text or a comment."""

    def __init__(self, kind, name, line, col, path, attrs=None):
        self.kind = kind            # "element", "text" or "comment"
        self.name = name
        self.line = line
        self.col = col
        self.path = path
        self.attrs = attrs or {}
        self.children = []
        self.text = ""
        self.parent = None

    def get(self, attr, default=None):
        return self.attrs.get(attr, default)

    def elements(self):
        """Element children, as TE walks them: comments and text skipped."""
        return [c for c in self.children if c.kind == "element"]

    def raw_children(self):
        """Children as libxml2 keeps them with XML_PARSE_NOBLANKS.

        A text of blanks only is dropped, except when it is the only
        content of its element.
        """
        if len(self.children) == 1:
            return list(self.children)
        return [c for c in self.children
                if not (c.kind == "text" and not c.text.strip())]

    def describe(self):
        if self.kind == "element":
            return "<%s>" % self.name
        return "a %s" % self.kind


class XmlLoadError(Exception):
    def __init__(self, path, line, col, message, fix):
        Exception.__init__(self, message)
        self.path = path
        self.line = line
        self.col = col
        self.message = message
        self.fix = fix


def _local(name):
    if NS_SEP in name:
        ns, local = name.split(NS_SEP, 1)
        return ("xi:" + local) if ns == XI_NS else local
    return name


def parse_xml(path, include_stack=()):
    """Parse a file into a Node tree, with XInclude resolved like TE."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        raise XmlLoadError(path, 0, 0, "cannot read the file: %s" %
                           e.strerror, "check that the file exists")

    parser = xml.parsers.expat.ParserCreate(namespace_separator=NS_SEP)
    root_holder = []
    stack = []

    def add(node):
        if stack:
            node.parent = stack[-1]
            stack[-1].children.append(node)
        else:
            if node.kind == "element":
                root_holder.append(node)

    def start(name, attrs):
        node = Node("element", _local(name), parser.CurrentLineNumber,
                    parser.CurrentColumnNumber + 1, path,
                    {_local(k): v for k, v in attrs.items()})
        add(node)
        stack.append(node)

    def end(name):
        stack.pop()

    def chars(data):
        if not stack:
            return
        last = stack[-1].children[-1] if stack[-1].children else None
        if last is not None and last.kind == "text":
            last.text += data
            return
        node = Node("text", "text", parser.CurrentLineNumber,
                    parser.CurrentColumnNumber + 1, path)
        node.text = data
        add(node)

    def comment(data):
        node = Node("comment", "comment", parser.CurrentLineNumber,
                    parser.CurrentColumnNumber + 1, path)
        node.text = data
        add(node)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.CommentHandler = comment
    try:
        parser.Parse(data, True)
    except xml.parsers.expat.ExpatError as e:
        raise XmlLoadError(
            path, e.lineno, e.offset + 1,
            "the file is not well-formed XML: %s" %
            xml.parsers.expat.ErrorString(e.code),
            "fix the XML syntax at this place (an unclosed or mismatched "
            "tag, a bare '&' or '<' in text, a broken attribute quote)")
    if not root_holder:
        raise XmlLoadError(path, 1, 1, "the file has no root element",
                           "write the root element")
    root = root_holder[0]
    _resolve_xinclude(root, path, include_stack + (os.path.abspath(path),))
    return root


def _resolve_xinclude(node, path, include_stack):
    for i, child in enumerate(list(node.children)):
        if child.kind != "element":
            continue
        if child.name == "xi:include":
            href = child.get("href")
            if not href:
                raise XmlLoadError(path, child.line, child.col,
                                   "<xi:include> has no 'href'",
                                   "give the path of the included file "
                                   "in 'href'")
            target = os.path.join(os.path.dirname(path), href)
            if child.get("parse", "xml") == "text":
                text = Node("text", "text", child.line, child.col, path)
                try:
                    with open(target, encoding="utf-8") as f:
                        text.text = f.read()
                except OSError as e:
                    raise XmlLoadError(path, child.line, child.col,
                                       "the included file '%s' cannot be "
                                       "read: %s" % (href, e.strerror),
                                       "fix 'href' or add the file")
                text.parent = node
                node.children[node.children.index(child)] = text
                continue
            if os.path.abspath(target) in include_stack:
                raise XmlLoadError(path, child.line, child.col,
                                   "'%s' includes itself" % href,
                                   "remove the circular <xi:include>")
            if not os.path.exists(target):
                raise XmlLoadError(path, child.line, child.col,
                                   "the included file '%s' does not exist "
                                   "(looked for %s)" % (href, target),
                                   "fix 'href' or add the file")
            sub = parse_xml(target, include_stack)
            sub.parent = node
            node.children[node.children.index(child)] = sub
        else:
            _resolve_xinclude(child, path, include_stack)


# --------------------------------------------------------------------------
# Problems and their report
# --------------------------------------------------------------------------

class Problem:
    def __init__(self, severity, node_or_path, what, effect, fix,
                 te_says=None, where=None, line=None):
        self.severity = severity
        if isinstance(node_or_path, Node):
            self.path = node_or_path.path
            self.line = node_or_path.line if line is None else line
        else:
            self.path = node_or_path
            self.line = line or 0
        self.what = what
        self.effect = effect
        self.fix = fix
        self.te_says = te_says
        self.where = where


class Report:
    def __init__(self, base):
        self.base = base
        self.problems = []
        self._seen = set()

    def add(self, problem):
        key = (problem.path, problem.line, problem.what)
        if key in self._seen:
            return
        self._seen.add(key)
        self.problems.append(problem)

    def error(self, node, what, effect, fix, te_says=None, where=None,
              line=None):
        self.add(Problem("ERROR", node, what, effect, fix, te_says, where,
                         line))

    def warning(self, node, what, effect, fix, te_says=None, where=None,
                line=None):
        self.add(Problem("WARNING", node, what, effect, fix, te_says, where,
                         line))

    def rel(self, path):
        try:
            r = os.path.relpath(path, self.base)
        except ValueError:
            return path
        return path if r.startswith("..") else r

    def errors(self):
        return [p for p in self.problems if p.severity == "ERROR"]

    def warnings(self):
        return [p for p in self.problems if p.severity == "WARNING"]


def _source_lines(path, line, cache={}):
    if path not in cache:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                cache[path] = f.read().split("\n")
        except OSError:
            cache[path] = []
    lines = cache[path]
    if not lines or line <= 0:
        return []
    out = []
    width = len(str(min(len(lines), line + 1)))
    for n in range(max(1, line - 2), min(len(lines), line + 1) + 1):
        mark = ">" if n == line else " "
        out.append("  %s %*d | %s" % (mark, width, n,
                                       lines[n - 1].rstrip()))
    return out


def print_report(report, checked, out):
    order = {"ERROR": 0, "WARNING": 1}
    problems = sorted(report.problems,
                      key=lambda p: (order[p.severity], report.rel(p.path),
                                     p.line))
    for p in problems:
        loc = report.rel(p.path)
        if p.line:
            loc += ":%d" % p.line
        out.write("\n%s %s\n" % (p.severity, loc))
        if p.where:
            out.write("  where:  %s\n" % p.where)
        out.write("  what:   %s\n" % p.what)
        out.write("  effect: %s\n" % p.effect)
        if p.te_says:
            out.write("  TE log: %s\n" % p.te_says)
        out.write("  fix:    %s\n" % p.fix)
        for l in _source_lines(p.path, p.line):
            out.write(l + "\n")

    errors = report.errors()
    warnings = report.warnings()
    trcs = [report.rel(f) for f in checked if not f.endswith("package.xml")]
    npkg = len(checked) - len(trcs)
    files = ", ".join(trcs + (["%d package.xml file(s)" % npkg] if npkg
                              else [])) or "nothing"
    bar = "=" * 72
    out.write("\n%s\n" % bar)
    if errors:
        per_file = {}
        for p in errors:
            per_file[report.rel(p.path)] = per_file.get(
                report.rel(p.path), 0) + 1
        out.write("FAIL: %d error(s), %d warning(s)\n" %
                  (len(errors), len(warnings)))
        for f, n in sorted(per_file.items()):
            out.write("  %-50s %d error(s)\n" % (f, n))
        out.write("The suite is NOT ready to build or run: fix every ERROR "
                  "above,\nthen run this check again.\n")
    else:
        out.write("OK: %d file(s) checked, 0 errors, %d warning(s)\n" %
                  (len(checked), len(warnings)))
        if warnings:
            out.write("Read every WARNING above: each one hides results "
                      "or a test.\n")
    out.write("Checked: %s\n%s\n" % (files, bar))


# --------------------------------------------------------------------------
# TRC database rules (lib/trc/db_io.c)
# --------------------------------------------------------------------------

def _trc_where(stack):
    return " > ".join(stack) if stack else "<trc_db>"


def _check_text_only(report, node, owner, where, effect):
    """get_text_content(): no element inside, one text node at most."""
    kids = node.raw_children()
    if not kids:
        return
    bad = [k for k in kids if k.kind != "text"]
    if len(kids) > 1 or bad:
        k = bad[0] if bad else kids[1]
        if k.kind == "comment":
            what = ("<%s> of %s contains an XML comment. This element "
                    "takes plain text only, and TE refuses a comment "
                    "inside it." % (node.name, owner))
            fix = "move the comment out of <%s>" % node.name
        else:
            what = ("<%s> of %s contains %s. This element takes plain "
                    "text only." % (node.name, owner, k.describe()))
            fix = ("keep only text inside <%s>; move %s out of it" %
                   (node.name, k.describe()))
        report.error(k, what, effect, fix,
                     te_says="Unexpected element '%s' in the node '%s' "
                     "with text content" % (k.name, node.name)
                     if len(kids) == 1 else
                     "Too many children in the node '%s' with text "
                     "content" % node.name,
                     where=where)


def _check_bool(report, node, attr, where, effect, te_fmt):
    v = node.get(attr)
    if v is not None and v not in BOOLEANS:
        report.error(node, "'%s=\"%s\"' is not a boolean." % (attr, v),
                     effect, "write %s=\"true\" or %s=\"false\"" %
                     (attr, attr), te_says=te_fmt % (attr, v), where=where)


class TrcStats:
    def __init__(self):
        self.tests = 0
        self.iters = 0
        # path tuple -> (node, set of iteration arg-name tuples)
        self.entries = {}
        # unknown_exp_status="passed_ok": a test without an entry is
        # expected to pass, so a missing entry hides nothing.
        self.passed_ok = False


def check_trc(report, root, stats):
    if root.name != "trc_db":
        report.error(root, "The root element is <%s>; a TRC database must "
                     "start with <trc_db>." % root.name, TRC_NO_RUN,
                     "make <trc_db> the root element",
                     te_says="Unexpected root element of the DB XML file")
        return
    if root.get("unknown_exp_status") == "passed_ok":
        stats.passed_ok = True
    for attr in ("last_match", "merged"):
        _check_bool(report, root, attr, "<trc_db>", TRC_NO_RUN,
                    "Invalid value of boolean property '%s': '%s'")
    _trc_tests(report, root.elements(), [], (), stats, allow_command=True)


def _trc_tests(report, elems, where, path, stats, allow_command):
    """get_tests(): [<command>] then <test>* (and include markers)."""
    i = 0
    if allow_command and elems and elems[0].name == "command":
        i = 1
    seen = {}
    for e in elems[i:]:
        if e.name in ("include", "xinclude_start", "xinclude_end"):
            continue
        if e.name != "test":
            hint = _trc_misplaced_hint(e)
            report.error(e, "%s is not allowed here: at this level only "
                         "<test> entries can follow. %s" %
                         (e.describe(), hint[0]), TRC_NO_RUN, hint[1],
                         te_says="get_tests: Unexpected element '%s'" %
                         e.name, where=_trc_where(where))
            continue
        name = e.get("name")
        if name is not None and name in seen:
            first = seen[name]
            report.error(e, "<test name=\"%s\"> is listed again; the first "
                         "entry is at line %d. TE uses only the FIRST "
                         "entry with a given name, so the iterations "
                         "of this entry are never matched." %
                         (name, first.line),
                         "The results of these iterations are reported as "
                         "unexpected (no expectation), and the known "
                         "issues written here have no effect.",
                         "merge the two entries: keep one <test name=\"%s\">"
                         " and put all its <iter> elements inside it, one "
                         "<iter> per set of argument values" % name,
                         where=_trc_where(where))
        elif name is not None:
            seen[name] = e
        _trc_test(report, e, where, path, stats)


def _trc_misplaced_hint(e):
    if e.name == "arg":
        return ("<arg> belongs inside an <iter>, before its <notes>.",
                "move this <arg> into the <iter> above, before <notes>")
    if e.name in ("notes", "results", "objective"):
        return ("<%s> is in the wrong place." % e.name,
                "check the order: <test> holds <objective>, [<notes>], "
                "<iter>...; <iter> holds <arg>..., [<notes>], "
                "<results>..., <test>...")
    if e.name == "iter":
        return ("<iter> belongs inside a <test>.",
                "move this <iter> into its <test>")
    return ("", "remove it or move it into the right element")


def _trc_test(report, t, where, path, stats):
    stats.tests += 1
    name = t.get("name")
    label = "<test name=\"%s\">" % name if name else "<test>"
    here = where + [label]
    w = _trc_where(here)
    if name is None:
        report.error(t, "%s has no 'name' attribute." % label, TRC_NO_RUN,
                     "add name=\"...\" with the test, session or package "
                     "name", te_says="Name of the test is missing", where=w)
    ttype = t.get("type")
    if ttype is not None and ttype not in TRC_TEST_TYPES:
        report.error(t, "type=\"%s\" is not a TRC test type." % ttype,
                     TRC_NO_RUN, "write type=\"script\", \"package\" or "
                     "\"session\"", te_says="Invalid type '%s' of the "
                     "test '%s'" % (ttype, name), where=w)
    for attr in ("auxiliary", "override"):
        _check_bool(report, t, attr, w, TRC_NO_RUN,
                    "Invalid value of boolean property '%s': '%s'")

    elems = t.elements()
    if not elems or elems[0].name != "objective":
        got = elems[0].describe() if elems else "nothing"
        report.error(elems[0] if elems else t,
                     "%s must start with <objective>, but it starts with %s."
                     % (label, got), TRC_NO_RUN,
                     "add <objective/> (it can be empty) as the first "
                     "element of the <test>",
                     te_says="Failed to get objective of the test '%s'" %
                     name, where=w)
        return
    _check_text_only(report, elems[0], label, w, TRC_NO_RUN)
    i = 1
    if i < len(elems) and elems[i].name == "notes":
        _check_text_only(report, elems[i], label, w, TRC_NO_RUN)
        i += 1
    if i < len(elems) and elems[i].name in ("include", "xinclude_start",
                                            "xinclude_end"):
        i += 1
    if i < len(elems) and elems[i].name == "globals":
        _trc_globals(report, elems[i], w)
        i += 1

    my_path = path + (name,)
    iter_args = []
    entry = stats.entries.setdefault(my_path, (t, []))
    n = 0
    for e in elems[i:]:
        if e.name in ("include", "xinclude_start", "xinclude_end"):
            continue
        if e.name != "iter":
            report.error(e, "%s is not allowed in %s after its <objective>"
                         " and <notes>: only <iter> elements can follow."
                         % (e.describe(), label), TRC_NO_RUN,
                         "the order inside <test> is <objective>, "
                         "[<notes>], <iter>...; move %s" % e.describe()
                         + (" into an <iter>, before <notes>"
                            if e.name == "arg" else
                            " into the right place"),
                         te_says="Unexpected element '%s' in test entry" %
                         e.name, where=w)
            break
        n += 1
        args = _trc_iter(report, e, here, n, my_path, stats)
        if args is not None:
            if args in iter_args:
                report.warning(e, "%s has two <iter> elements with the "
                               "same arguments %s. TE matches the first "
                               "one only." % (label, _fmt_args(args)),
                               "The expectations of this <iter> are "
                               "ignored.",
                               "merge the two <iter> elements into one",
                               where=w)
            iter_args.append(args)
    entry[1].extend(a for a in iter_args)


def _fmt_args(args):
    if not args:
        return "(none)"
    return ", ".join("%s=%s" % (k, v) for k, v in args)


def _trc_globals(report, g, where):
    for e in g.elements():
        if e.name != "global":
            break
        if e.get("name") is None:
            report.error(e, "<global> has no 'name' attribute.", TRC_NO_RUN,
                         "add name=\"...\"",
                         te_says="Name of the global is missing",
                         where=where)
        if e.get("value") is None:
            sub = e.elements()
            if not sub or sub[0].name != "value":
                report.error(e, "<global name=\"%s\"> has no value." %
                             e.get("name"), TRC_NO_RUN,
                             "add value=\"...\" or a <value> child",
                             te_says="get_globals: no value for global %s"
                             % e.get("name"), where=where)


def _trc_iter(report, it, where, n, path, stats):
    """alloc_and_get_test_iter(): <arg>* [<notes>] <results>* <test>*."""
    stats.iters += 1
    here = where + ["<iter> #%d" % n]
    w = _trc_where(here)
    ok = True
    if it.get("n") is not None:
        report.error(it, "<iter n=\"...\"> is not supported by TE.",
                     TRC_NO_RUN, "remove the 'n' attribute",
                     te_says="Number of iterations is not supported yet",
                     where=w)
        ok = False
    res = it.get("result")
    if res is None:
        report.error(it, "<iter> has no 'result' attribute (the expected "
                     "result of the iteration).", TRC_NO_RUN,
                     "add result=\"PASSED\" (or FAILED, SKIPPED, UNSPEC, "
                     "FAKED)", te_says="Cannot get test iteration result",
                     where=w)
        ok = False
    elif res not in TRC_RESULTS:
        report.error(it, "result=\"%s\" is not a TE result." % res,
                     TRC_NO_RUN, "write one of: %s" %
                     ", ".join(TRC_RESULTS),
                     te_says="Unknown result '%s' of the test iteration" %
                     res, where=w)
        ok = False

    elems = it.elements()
    i = 0
    args = []
    while i < len(elems) and elems[i].name == "arg":
        a = elems[i]
        if a.get("name") is None:
            report.error(a, "<arg> has no 'name' attribute.", TRC_NO_RUN,
                         "add name=\"...\" with the test argument name",
                         te_says="Name of the argument is missing", where=w)
            ok = False
        else:
            args.append((a.get("name"), "".join(
                c.text for c in a.children if c.kind == "text").strip()))
        i += 1
    notes = None
    if i < len(elems) and elems[i].name == "notes":
        notes = elems[i]
        _check_text_only(report, notes, "<iter>", w, TRC_NO_RUN)
        i += 1
    while i < len(elems) and elems[i].name == "results":
        _trc_results(report, elems[i], w)
        i += 1
    rest = elems[i:]
    if rest:
        e = rest[0]
        if e.name == "arg" and notes is not None:
            names = [x.get("name") for x in rest if x.name == "arg"]
            report.error(e, "<arg name=\"%s\"> comes after <notes>. Inside "
                         "<iter> TE reads <arg>... first, then <notes>, "
                         "then <results>..., then <test>... -- in this "
                         "order only." % e.get("name"), TRC_NO_RUN,
                         "move %s above <notes/> (line %d) in this <iter>"
                         % (", ".join("<arg name=\"%s\">" % x
                                      for x in names), notes.line),
                         te_says="get_tests: Unexpected element 'arg'",
                         where=w)
            ok = False
        elif e.name != "test":
            if e.name == "notes":
                fix = ("keep one <notes> per <iter>, placed after the "
                       "<arg> elements and before <results>")
            elif e.name == "arg":
                fix = ("move this <arg> above the <results> elements "
                       "of the <iter>")
            else:
                fix = ("the order inside <iter> is <arg>..., [<notes>], "
                       "<results>..., <test>...; move or remove %s" %
                       e.describe())
            report.error(e, "%s is not allowed at this place inside "
                         "<iter>." % e.describe(), TRC_NO_RUN, fix,
                         te_says="get_tests: Unexpected element '%s'" %
                         e.name, where=w)
            ok = False
        else:
            _trc_tests(report, rest, here, path, stats, allow_command=False)
    return tuple(sorted(args)) if ok else None


def _trc_results(report, r, where):
    tags = r.get("tags")
    if tags is not None and tags.count("(") != tags.count(")"):
        report.error(r, "tags=\"%s\" has unbalanced parentheses." % tags,
                     TRC_NO_RUN, "fix the tag expression", where=where)
    for e in r.elements():
        if e.name != "result":
            report.error(e, "<results> can hold only <result> elements, "
                         "not %s." % e.describe(), TRC_NO_RUN,
                         "wrap it: <results tags=\"...\"><result "
                         "value=\"FAILED\"><verdict>...</verdict></result>"
                         "</results>",
                         te_says="Unexpected node '%s' in the tagged result"
                         % e.name, where=where)
            continue
        v = e.get("value")
        if v is None or v not in TRC_RESULTS:
            report.error(e, "<result> needs value= one of %s, got %s." %
                         (", ".join(TRC_RESULTS),
                          "nothing" if v is None else "\"%s\"" % v),
                         TRC_NO_RUN, "write value=\"PASSED\" or another "
                         "TE result", where=where)
        for vd in e.elements():
            if vd.name != "verdict":
                report.error(vd, "<result> can hold only <verdict> "
                             "elements, not %s." % vd.describe(),
                             TRC_NO_RUN, "replace it with <verdict>text"
                             "</verdict> or remove it",
                             te_says="Unexpected node '%s' in the tagged "
                             "result entry" % vd.name, where=where)
            else:
                _check_text_only(report, vd, "<result>", where, TRC_NO_RUN)


# --------------------------------------------------------------------------
# package.xml rules (engine/tester/config_parse.c)
# --------------------------------------------------------------------------

class PkgInfo:
    """What the packages say, for the cross-check with the TRC."""

    def __init__(self):
        # path tuple (package names and script names) -> node
        self.runs = {}
        self.files = []


def _first_raw(node):
    for c in node.raw_children():
        return c
    return None


def _uint_attr(report, node, attr, where):
    v = node.get(attr)
    if v is not None and not re.fullmatch(r"\s*\d+\s*", v):
        report.error(node, "%s=\"%s\" is not a non-negative integer." %
                     (attr, v), PKG_NO_RUN, "write a number, for example "
                     "%s=\"60\"" % attr, where=where)


def _test_attrs(report, node, where):
    _uint_attr(report, node, "timeout", where)
    tc = node.get("track_conf")
    if tc is not None:
        bad = [t for t in tc.split("|") if t not in TRACK_CONF]
        if bad:
            report.error(node, "track_conf=\"%s\" has an unknown value "
                         "'%s'." % (tc, bad[0]), PKG_NO_RUN,
                         "use %s, joined with '|'" % ", ".join(TRACK_CONF),
                         te_says="Invalid value '%s' of 'track_conf' "
                         "property" % tc, where=where)
    for attr in ("track_conf_handdown",):
        v = node.get(attr)
        if v is not None and v not in HANDDOWN:
            report.error(node, "%s=\"%s\" is not one of %s." %
                         (attr, v, ", ".join(HANDDOWN)), PKG_NO_RUN,
                         "fix the value", where=where)


def check_package_file(report, path, info, scope, chain, visited):
    """parse_test_package() + get_test_package() for one package.xml."""
    apath = os.path.abspath(path)
    if apath in chain:
        report.error(path, "This package.xml includes itself through "
                     "<package> run items: %s." %
                     " -> ".join(report.rel(c) for c in chain + (apath,)),
                     PKG_NO_RUN, "break the cycle", line=1)
        return
    first_visit = apath not in visited
    visited.add(apath)
    if first_visit:
        info.files.append(path)
    try:
        root = parse_xml(path)
    except XmlLoadError as e:
        report.error(e.path, e.message, PKG_NO_RUN, e.fix, line=e.line)
        return
    name = os.path.basename(os.path.dirname(apath))
    where = "%s" % report.rel(path)
    if root.name != "package":
        report.error(root, "The root element is <%s>; a package.xml must "
                     "start with <package version=\"1.0\">." % root.name,
                     PKG_NO_RUN, "make <package version=\"1.0\"> the root",
                     te_says="Incorrect root node '%s' in the Test Package "
                     "file" % root.name, where=where)
        return
    ver = root.get("version")
    if ver != "1.0":
        report.error(root, "<package> needs version=\"1.0\", got %s." %
                     ("nothing" if ver is None else "\"%s\"" % ver),
                     PKG_NO_RUN, "write <package version=\"1.0\">",
                     te_says="'version' of the Test Package file is not "
                     "specified" if ver is None else
                     "Unsupported version %s of the Test Package file" % ver,
                     where=where)

    # get_test_package() reads root->children directly: a comment there
    # is NOT skipped.
    first = _first_raw(root)
    elems = root.elements()
    if first is None or first.kind != "element" or \
            first.name != "description":
        if first is not None and first.kind == "comment":
            what = ("The first thing inside <package> is an XML comment. "
                    "TE reads the first child of <package> as "
                    "<description> without skipping comments, so the "
                    "package has no description.")
            fix = ("move the comment above <package> or into "
                   "<description>; <description> must be the first child")
        else:
            what = ("<package> must start with <description>, but it "
                    "starts with %s." %
                    (first.describe() if first is not None else "nothing"))
            fix = "add <description>...</description> as the first child"
        report.error(first if first is not None else root, what,
                     PKG_NO_RUN, fix,
                     te_says="Failed to get mandatory description of the "
                     "test package '%s'" % name, where=where)
        rest = [e for e in elems if e.name != "description"]
    else:
        _check_text_only(report, first, "<package>", where, PKG_NO_RUN)
        rest = elems[1:]

    i = 0
    while i < len(rest) and rest[i].name == "author":
        a = rest[i]
        if a.raw_children():
            report.error(a, "<author> cannot have content.", PKG_NO_RUN,
                         "write <author mailto=\"...\"/>",
                         te_says="'person_info' cannot have children",
                         where=where)
        if a.get("mailto") is None:
            report.error(a, "<author> has no 'mailto' attribute.",
                         PKG_NO_RUN, "write <author mailto=\"name@host\"/>",
                         te_says="'mailto' attribute is mandatory in "
                         "person info", where=where)
        i += 1
    while i < len(rest) and rest[i].name == "req":
        _req(report, rest[i], True, where)
        i += 1
    if i < len(rest) and rest[i].name == "session":
        _session(report, rest[i], path, info, scope, chain + (apath,),
                 visited, where)
        i += 1
    else:
        report.error(rest[i] if i < len(rest) else root,
                     "<package> has no <session>%s." %
                     (" at this place (found %s)" % rest[i].describe()
                      if i < len(rest) else ""), PKG_NO_RUN,
                     "the order inside <package> is <description>, "
                     "<author>..., <req>..., <session>",
                     te_says="'session' is mandatory in Test Package "
                     "description", where=where)
    if i < len(rest):
        e = rest[i]
        report.error(e, "%s is not allowed after <session> in <package>; "
                     "<session> must be the last element." % e.describe(),
                     PKG_NO_RUN, "move %s into <session> or remove it" %
                     e.describe(), te_says="Unexpected element '%s' in Test "
                     "Package file" % e.name, where=where)


def _req(report, r, allow_sticky, where):
    if r.raw_children():
        report.error(r, "<req> cannot have content.", PKG_NO_RUN,
                     "write <req id=\"...\"/>",
                     te_says="'requirement' cannot have children",
                     where=where)
    if (r.get("id") is None) == (r.get("ref") is None):
        report.error(r, "<req> needs exactly one of 'id' or 'ref'.",
                     PKG_NO_RUN, "write <req id=\"NAME\"/> or "
                     "<req ref=\"ARG\"/>",
                     te_says="One and only one of 'id' or 'ref' attributes "
                     "must present for requirement", where=where)
    if r.get("exclude") is not None:
        report.error(r, "'exclude' on <req> is not supported any more.",
                     PKG_NO_RUN, "remove 'exclude'",
                     te_says="Unexpected 'exclude' property", where=where)
    if r.get("sticky") is not None:
        if r.get("sticky") not in BOOLEANS:
            report.error(r, "sticky=\"%s\" is not a boolean." %
                         r.get("sticky"), PKG_NO_RUN,
                         "write sticky=\"true\"", where=where)
        elif not allow_sticky:
            report.error(r, "'sticky' requirements are not allowed on a "
                         "<script>.", PKG_NO_RUN, "remove 'sticky'",
                         te_says="'sticky' requirements are not allowed "
                         "for configurations and scripts", where=where)


def _session(report, s, path, info, scope, chain, visited, where):
    _test_attrs(report, s, where)
    v = s.get("simultaneous")
    if v is not None and v not in BOOLEANS:
        report.error(s, "simultaneous=\"%s\" is not a boolean." % v,
                     PKG_NO_RUN, "write \"true\" or \"false\"", where=where)
    elems = s.elements()
    i = 0
    if i < len(elems) and elems[i].name == "objective":
        _check_text_only(report, elems[i], "<session>", where, PKG_NO_RUN)
        i += 1
    while i < len(elems) and elems[i].name == "command_monitor":
        i += 1
    my_scope = {"types": set(scope["types"]),
                "templates": dict(scope["templates"]),
                "names": scope["names"]}

    def vars_block(nodes):
        for e in nodes:
            if e.name in ("arg", "var"):
                _var_arg(report, e, e.name == "var", my_scope, where)
            elif e.name == "enum":
                _enum(report, e, my_scope, where)
                if e.get("name"):
                    my_scope["types"].add(e.get("name"))
            elif e.name == "vars":
                vars_block(e.elements())
            elif e.name == "include":
                pass
            else:
                return False
        return True

    while i < len(elems) and elems[i].name in ("arg", "var", "enum",
                                                "vars", "include"):
        vars_block([elems[i]])
        i += 1
    while i < len(elems) and elems[i].name == "req":
        _req(report, elems[i], True, where)
        i += 1
    while i < len(elems) and elems[i].name == "run-template":
        t = elems[i]
        _run_item(report, t, path, info, my_scope, chain, visited, where,
                  role="template")
        if t.get("name"):
            my_scope["templates"][t.get("name")] = t
        i += 1
    for role in ("exception", "keepalive", "prologue", "epilogue"):
        if i < len(elems) and elems[i].name == role:
            _run_item(report, elems[i], path, info, my_scope, chain,
                      visited, where, role=role)
            i += 1
    while i < len(elems) and elems[i].name == "run":
        _run_item(report, elems[i], path, info, my_scope, chain, visited,
                  where, role="run")
        i += 1
    if i < len(elems):
        e = elems[i]
        order = ("<session> holds, in this order: [<objective>], "
                 "<command_monitor>..., <arg>/<var>/<enum>..., <req>..., "
                 "<run-template>..., [<exception>], [<keepalive>], "
                 "[<prologue>], [<epilogue>], <run>...")
        if e.name in ("prologue", "epilogue", "exception", "keepalive",
                      "arg", "var", "enum", "req", "run-template"):
            what = ("%s is out of order inside <session>. %s" %
                    (e.describe(), order))
            fix = "move %s to its place in this order" % e.describe()
        else:
            what = "%s is not allowed inside <session>. %s" % (
                e.describe(), order)
            fix = "remove %s or wrap it in a <run>" % e.describe()
        report.error(e, what, PKG_NO_RUN, fix,
                     te_says="Unexpected element '%s' in session: line=%u"
                     .replace("%u", str(e.line)) % e.name, where=where)


def _var_arg(report, a, is_var, scope, where):
    kind = "<var>" if is_var else "<arg>"
    name = a.get("name")
    if name is None:
        report.error(a, "%s has no 'name' attribute." % kind, PKG_NO_RUN,
                     "add name=\"...\"",
                     te_says="Name is required for simple variable",
                     where=where)
    typ = a.get("type")
    if typ is not None and typ not in scope["types"] and \
            typ not in BUILTIN_TYPES:
        report.error(a, "%s name=\"%s\" uses type=\"%s\", but no <enum "
                     "name=\"%s\"> is defined in this or an outer session."
                     % (kind, name, typ, typ), PKG_NO_RUN,
                     "define <enum name=\"%s\"> before it, or fix the "
                     "type name" % typ, te_says="Type '%s' not found" % typ,
                     where=where)
    values = []
    for e in a.elements():
        if e.name != "value":
            report.error(e, "%s name=\"%s\" can hold only <value> "
                         "elements, not %s." % (kind, name, e.describe()),
                         PKG_NO_RUN, "replace it with <value>...</value>",
                         te_says="Unexpected element '%s' in argument" %
                         e.name, where=where)
            break
        _value(report, e, typ, kind, name, where)
        values.append(e)
    srcs = (a.get("ref") is not None) + (a.get("value") is not None) + \
        (len(values) > 0)
    if srcs > 1:
        report.error(a, "%s name=\"%s\" has more than one source of its "
                     "value (use only one of: ref=, value=, <value> "
                     "children)." % (kind, name), PKG_NO_RUN,
                     "keep one source of the value",
                     te_says="Too many sources of %s '%s' value" %
                     ("variable" if is_var else "argument", name),
                     where=where)
    pref = a.get("preferred")
    if pref is not None and pref not in [v.get("name") for v in values]:
        report.error(a, "preferred=\"%s\" names no <value name=\"%s\"> of "
                     "%s name=\"%s\"." % (pref, pref, kind, name),
                     PKG_NO_RUN, "name the preferred <value> or fix "
                     "'preferred'", te_says="Value with 'name'='%s' not "
                     "found to be preferred" % pref, where=where)


def _value(report, v, default_type, kind, owner, where):
    has_content = any(c.kind == "element" or
                      (c.kind == "text" and c.text != "")
                      for c in v.children)
    if (v.get("ref") is not None or v.get("ext") is not None) and \
            v.children:
        report.error(v, "<value> of %s name=\"%s\" has both a ref/ext and "
                     "text." % (kind, owner), PKG_NO_RUN,
                     "keep either the reference or the text",
                     te_says="Plain value used together with a reference",
                     where=where)
    if not has_content and v.get("ref") is None and v.get("ext") is None \
            and v.get("type") is None and default_type is None:
        report.error(v, "<value> of %s name=\"%s\" is empty and has no "
                     "ref=, ext= or type=." % (kind, owner), PKG_NO_RUN,
                     "write the value as text: <value>...</value>",
                     te_says="There is no source of value", where=where)


def _enum(report, e, scope, where):
    name = e.get("name")
    if name is None:
        report.error(e, "<enum> has no 'name' attribute.", PKG_NO_RUN,
                     "add name=\"...\"",
                     te_says="Name is required for types", where=where)
    vals = 0
    for c in e.elements():
        if c.name != "value":
            report.error(c, "<enum name=\"%s\"> can hold only <value> "
                         "elements, not %s." % (name, c.describe()),
                         PKG_NO_RUN, "remove %s" % c.describe(),
                         te_says="Unexpected element '%s' in enum '%s'" %
                         (c.name, name), where=where)
            break
        _value(report, c, e.get("type"), "<enum>", name, where)
        vals += 1
    if vals == 0:
        report.error(e, "<enum name=\"%s\"> has no <value>." % name,
                     PKG_NO_RUN, "add at least one <value>",
                     te_says="Enum '%s' is empty" % name, where=where)


def _run_item(report, r, path, info, scope, chain, visited, where, role):
    service = role in ("exception", "keepalive", "prologue", "epilogue")
    template = role == "template"
    label = "<%s>" % r.name
    tmpl_name = r.get("template")
    tmpl = None
    if tmpl_name is not None:
        if template:
            report.error(r, "A <run-template> cannot use 'template'.",
                         PKG_NO_RUN, "remove the 'template' attribute",
                         te_says="'template' attribute is forbidden in run "
                         "template", where=where)
        elif tmpl_name not in scope["templates"]:
            report.error(r, "%s uses template=\"%s\", but no <run-template "
                         "name=\"%s\"> is defined in this or an outer "
                         "session." % (label, tmpl_name, tmpl_name),
                         PKG_NO_RUN, "define the run-template first or fix "
                         "the name", where=where)
        else:
            tmpl = scope["templates"][tmpl_name]
    if template and r.get("name") is None:
        report.error(r, "<run-template> has no 'name' attribute.",
                     PKG_NO_RUN, "add name=\"...\"",
                     te_says="'name' attribute is missing in run template",
                     where=where)
    if not service:
        _uint_attr(report, r, "iterate", where)
        dc = r.get("dial_coef")
        if dc is not None:
            try:
                float(dc)
            except ValueError:
                report.error(r, "dial_coef=\"%s\" is not a number." % dc,
                             PKG_NO_RUN, "write a number", where=where)
    _uint_attr(report, r, "loglevel", where)
    hd = r.get("handdown")
    if hd is not None and hd not in HANDDOWN:
        report.error(r, "handdown=\"%s\" is not one of %s." %
                     (hd, ", ".join(HANDDOWN)), PKG_NO_RUN, "fix the value",
                     where=where)

    elems = r.elements()
    i = 0
    while i < len(elems) and elems[i].name == "command_monitor":
        i += 1
    tmpl_is_script = tmpl is not None and any(
        e.name == "script" for e in tmpl.elements())
    if i >= len(elems):
        if not tmpl_is_script:
            report.error(r, "%s is empty: it must hold a <script>, a "
                         "<session> or a <package>." % label, PKG_NO_RUN,
                         "add <script name=\"...\"/> inside it",
                         te_says="Empty 'run' item", where=where)
        return
    head = elems[i]
    if head.name == "script":
        _script(report, head, path, info, scope, where, template,
                tmpl is not None, r.get("name"))
        i += 1
    elif head.name == "session":
        if template:
            report.error(head, "A <run-template> cannot hold a <session>.",
                         PKG_NO_RUN, "use a <script> in the template",
                         te_says="Session templates are not supported",
                         where=where)
        _session(report, head, path, info, scope, chain, visited, where)
        i += 1
    elif head.name == "package" and not service:
        if template or tmpl is not None:
            report.error(head, "Package templates are not supported.",
                         PKG_NO_RUN, "remove the template",
                         te_says="Package templates are not supported",
                         where=where)
        _package_ref(report, head, path, info, scope, chain, visited, where,
                     r.get("name"))
        i += 1
    elif not (template and head.name == "arg"):
        allowed = "<script> or <session>" if service else \
            "<script>, <session> or <package>"
        report.error(head, "%s must start with %s, but it starts with %s." %
                     (label, allowed, head.describe()), PKG_NO_RUN,
                     "put the %s first inside %s; the <arg> elements come "
                     "after it" % (allowed, label),
                     te_says="The first element '%s' in run item is "
                     "incorrect" % head.name, where=where)
        return
    while i < len(elems) and elems[i].name == "arg":
        _var_arg(report, elems[i], False, scope, where)
        i += 1
    if i < len(elems) and head.name == "package" and \
            elems[i].name == "package":
        names = [x.get("name") for x in elems[i - 1:] if x.name == "package"]
        report.error(elems[i], "%s holds %d <package> elements. A <run> runs "
                     "ONE package; TE reads the first one and refuses the "
                     "rest." % (label, len(names)), PKG_NO_RUN,
                     "write one <run> per package: %s" %
                     " ".join("<run><package name=\"%s\"/></run>" % n
                              for n in names),
                     te_says="Unexpected element 'package' in run item",
                     where=where)
        return
    if i < len(elems):
        e = elems[i]
        report.error(e, "%s is not allowed at this place in %s. A run item "
                     "holds <command_monitor>..., then one <script>, "
                     "<session> or <package>, then <arg>...." %
                     (e.describe(), label), PKG_NO_RUN,
                     "move %s %s" % (e.describe(),
                                     "into the <script>" if e.name in
                                     ("objective", "req", "execute") else
                                     "or remove it"),
                     te_says="Unexpected element '%s' in run item" % e.name,
                     where=where)


def _script(report, s, path, info, scope, where, template, has_tmpl,
            run_name=None):
    name = s.get("name")
    if name is None and not template and not has_tmpl:
        report.error(s, "<script> has no 'name' attribute.", PKG_NO_RUN,
                     "add name=\"...\" with the test binary name",
                     te_says="'name' attribute is missing in script call "
                     "description", where=where)
    _test_attrs(report, s, where)
    seen = set()
    for e in s.elements():
        if e.name in ("objective", "execute"):
            if e.name in seen:
                report.error(e, "<script name=\"%s\"> has two <%s> "
                             "elements." % (name, e.name), PKG_NO_RUN,
                             "keep one <%s>" % e.name,
                             te_says="Multiple '%s' elements in script '%s'"
                             % (e.name, name), where=where)
            seen.add(e.name)
            _check_text_only(report, e, "<script>", where, PKG_NO_RUN)
        elif e.name == "req":
            _req(report, e, False, where)
        else:
            report.error(e, "%s is not allowed inside <script>. A <script> "
                         "holds only <objective>, <req> and <execute>; the "
                         "<arg> elements go after </script>, inside the "
                         "<run>." % e.describe(), PKG_NO_RUN,
                         "move %s after </script>" % e.describe()
                         if e.name == "arg" else "remove %s" % e.describe(),
                         te_says="Unexpected element '%s' in script '%s' "
                         "call description" % (e.name, name), where=where)
            break
    if name is not None and not template:
        # TRC names a script by its <run name="..."> when it has one, and
        # by the script name otherwise (test_get_name()).
        key = scope["names"] + (run_name or name,)
        info.runs.setdefault(key, s)
        if "execute" not in seen:
            _check_built(report, s, path, name, where)


def _check_built(report, s, path, name, where):
    meson = os.path.join(os.path.dirname(path), "meson.build")
    if not os.path.exists(meson):
        return
    try:
        with open(meson, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return
    if not re.search(r"""['"]%s['"]""" % re.escape(name), text):
        report.error(s, "<script name=\"%s\"> is not listed in %s, so "
                       "the test binary is not built." %
                       (name, report.rel(meson)),
                       "The Tester cannot start this test: its result is "
                       "an error, and nothing of it is checked.",
                       "add '%s' to the tests list in %s (and the %s.c "
                       "file next to it)" % (name, report.rel(meson), name),
                       where=where)


def _package_ref(report, p, path, info, scope, chain, visited, where,
                 run_name=None):
    name = p.get("name")
    if name is None:
        report.error(p, "<package> run item has no 'name' attribute.",
                     PKG_NO_RUN, "add name=\"...\" with the package "
                     "directory name",
                     te_says="Name of the Test Package to run is "
                     "unspecified", where=where)
        return
    first = _first_raw(p)
    if first is not None and not (first.kind == "element" and
                                  first.name == "objective"):
        report.error(first, "Inside <package name=\"%s\"> only an "
                     "<objective> is allowed, and it must be the first "
                     "child; found %s." % (name, first.describe()),
                     PKG_NO_RUN, "remove %s from the <package> run item" %
                     first.describe(),
                     te_says="Unsupported node '%s' in the package item" %
                     first.name, where=where)
    src = p.get("src")
    base = os.path.dirname(path)
    target = os.path.join(base, src) if src else \
        os.path.join(base, name, "package.xml")
    if not os.path.exists(target):
        report.error(p, "<package name=\"%s\"> points to %s, which does "
                     "not exist." % (name, report.rel(target)), PKG_NO_RUN,
                     "create %s, or fix the name (it is the directory of "
                     "the package, next to this package.xml)" %
                     report.rel(target),
                     te_says="Parsing/preprocessing of the package '%s' "
                     "failed" % name, where=where)
        return
    # TRC names a package by the package name, whatever the <run name>
    # is (test_get_name() in engine/tester/tester_conf.h).
    key = scope["names"] + (name,)
    info.runs.setdefault(key, p)
    sub_scope = {"types": scope["types"], "templates": scope["templates"],
                 "names": key}
    check_package_file(report, target, info, sub_scope, chain, visited)


# --------------------------------------------------------------------------
# TRC <-> packages
# --------------------------------------------------------------------------

def cross_check(report, trc_stats, trc_path, info):
    trc_paths = set(trc_stats.entries)
    run_paths = set(info.runs)
    if not trc_paths or not run_paths:
        return
    roots = {p[0] for p in run_paths}
    trc_roots = {p[0] for p in trc_paths}
    if not roots & trc_roots:
        report.warning(trc_path, "The TRC database describes %s, but the "
                       "suite package is %s." %
                       (", ".join(sorted(trc_roots)),
                        ", ".join(sorted(roots))),
                       "No result of the suite matches an expectation: "
                       "every result is reported as unexpected.",
                       "rename the top <test> of conf/trc.xml to the suite "
                       "package name", line=1)
        return
    missing = {}
    for p in sorted(run_paths - trc_paths if not trc_stats.passed_ok
                    else ()):
        if p[:-1] and p[:-1] not in trc_paths and p[:-1] in run_paths:
            continue        # its parent is missing: reported there
        missing.setdefault(p[:-1], []).append(p)
    for parent, paths in sorted(missing.items()):
        nodes = [info.runs[p] for p in paths]
        names = ", ".join("'%s'" % p[-1] for p in paths)
        report.warning(nodes[0], "conf/trc.xml has no entry for %d run "
                       "item(s) of %s: %s." %
                       (len(paths), "/".join(parent) or "the suite",
                        names),
                       "Their results are reported as unexpected, and no "
                       "known issue can be recorded for them.",
                       "add a <test name=\"...\" type=\"script|package\"> "
                       "with its <iter> elements for each of them under %s "
                       "in conf/trc.xml" % ("/".join(parent) or "the top"),
                       where="/".join(parent) or None)
    dead = {}
    for p in sorted(trc_paths - run_paths):
        if p[:-1] and p[:-1] not in run_paths:
            continue
        dead.setdefault(p[:-1], []).append(p)
    for parent, paths in sorted(dead.items()):
        # An entry that expects something other than a plain pass records
        # a known issue; when it is dead, that issue is silently lost.
        for p in paths:
            node = trc_stats.entries[p][0]
            if not _has_expectations(node):
                continue
            paths = [x for x in paths if x != p]
            same = sorted(k[-1] for k in run_paths
                          if k[:-1] == parent and k[-1].startswith(p[-1]))
            report.error(node, "<test name=\"%s\"> records expected results "
                         "(known issues), but no run item is named '%s'%s. "
                         "For a <script>, TE looks up the TRC by the <run "
                         "name=\"...\"> when the run has one, and by the "
                         "script name otherwise." %
                         (p[-1], p[-1], " (the runs are named %s)" %
                          ", ".join(same) if same else ""),
                         "These expectations never apply: a known issue "
                         "shows up as a new, unexpected failure, and the "
                         "verdict of the run is wrong.",
                         "remove name=\"...\" from those <run> elements so "
                         "they are looked up as '%s', or rename this entry "
                         "(one <test> per run name)" % p[-1]
                         if same else "rename the entry to the run item it "
                         "describes", where="/".join(parent))
        if not paths:
            continue
        node = trc_stats.entries[paths[0]][0]
        report.warning(node, "conf/trc.xml has entries that no package.xml "
                       "runs, under %s: %s." %
                       ("/".join(parent) or "the top",
                        ", ".join("'%s'" % p[-1] for p in paths)),
                       "These entries are dead: they match no result.",
                       "remove them, or fix their names to the tests they "
                       "describe", where="/".join(parent) or None)


# --------------------------------------------------------------------------
# Finding the files
# --------------------------------------------------------------------------

def _has_expectations(test):
    for it in test.elements():
        if it.name != "iter":
            continue
        if it.get("result", "PASSED") != "PASSED":
            return True
        if any(e.name == "results" for e in it.elements()):
            return True
    return False


def find_files(suite):
    trcs, pkgs = [], []
    conf = os.path.join(suite, "conf")
    if os.path.isdir(conf):
        for dirpath, dirnames, filenames in os.walk(conf):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                if f.endswith(".xml") and "trc" in f:
                    p = os.path.join(dirpath, f)
                    # conf/trc.xml is the TRC database whatever its root
                    # is; other files only when they are one.
                    if p == os.path.join(conf, "trc.xml") or \
                            _root_name(p) == "trc_db":
                        trcs.append(p)
    for dirpath, dirnames, filenames in os.walk(suite):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith("."))
        if "package.xml" in filenames:
            pkgs.append(os.path.join(dirpath, "package.xml"))
    return sorted(trcs), pkgs


def tester_conf_roots(suite):
    """The packages conf/tester.conf runs: <run><package name="X"/>."""
    conf = os.path.join(suite, "conf", "tester.conf")
    try:
        with open(conf, encoding="utf-8", errors="replace") as f:
            text = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
    except OSError:
        return []
    roots = []
    for m in re.finditer(r"<package\b([^>]*)>", text):
        attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', m.group(1)))
        name = attrs.get("name")
        p = os.path.join(suite, name, "package.xml") if name else None
        if p and os.path.exists(p) and p not in roots:
            roots.append(p)
    return roots


def _root_name(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8192).decode("utf-8", "replace")
    except OSError:
        return None
    head = re.sub(r"<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*>", "", head,
                  flags=re.S)
    m = re.search(r"<([A-Za-z_][\w.-]*)", head)
    return m.group(1) if m else None


def _referenced(pkgs):
    """package.xml files named by a <package> run item of another one."""
    refs = set()
    for p in pkgs:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                text = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
        except OSError:
            continue
        for m in re.finditer(r"<package\b([^>]*)>", text):
            attrs = dict(re.findall(r'(\w+)\s*=\s*"([^"]*)"', m.group(1)))
            if "version" in attrs:
                continue
            if "src" in attrs:
                t = os.path.join(os.path.dirname(p), attrs["src"])
            elif "name" in attrs:
                t = os.path.join(os.path.dirname(p), attrs["name"],
                                 "package.xml")
            else:
                continue
            refs.add(os.path.abspath(t))
    return refs


# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Check conf/trc.xml and package.xml files of a TE "
        "test suite against the rules of the TE parser.")
    ap.add_argument("suite", nargs="?", default=None,
                    help="suite directory (default: current directory)")
    ap.add_argument("--trc", action="append", default=[],
                    help="a TRC database to check (repeatable)")
    ap.add_argument("--package", action="append", default=[],
                    help="a top-level package.xml to check (repeatable)")
    args = ap.parse_args(argv)

    if args.trc or args.package:
        suite = os.path.abspath(args.suite or os.getcwd())
        trcs = [os.path.abspath(t) for t in args.trc]
        pkgs = [os.path.abspath(p) for p in args.package]
        roots = pkgs
    else:
        suite = os.path.abspath(args.suite or os.getcwd())
        if not os.path.isdir(suite):
            sys.stderr.write("check-ts-xml: %s is not a directory\n" %
                             suite)
            return 2
        trcs, pkgs = find_files(suite)
        roots = tester_conf_roots(suite)
        if roots:
            # Only what the Tester reads: other package.xml files (test
            # fixtures, examples) are not part of the suite.
            pkgs = []
        else:
            refs = _referenced(pkgs)
            roots = [p for p in pkgs if os.path.abspath(p) not in refs]
        if not trcs and not pkgs and not roots:
            sys.stderr.write(
                "check-ts-xml: no conf/trc.xml and no package.xml under "
                "%s.\nRun it from the root of a TE test suite, or give "
                "the suite directory.\n" % suite)
            return 2

    report = Report(suite)
    checked = []
    trc_stats = TrcStats()
    for t in trcs:
        checked.append(t)
        try:
            root = parse_xml(t)
        except XmlLoadError as e:
            report.error(e.path, e.message, TRC_NO_RUN, e.fix, line=e.line)
            continue
        check_trc(report, root, trc_stats)

    info = PkgInfo()
    visited = set()
    base_scope = {"types": set(), "templates": {}, "names": ()}
    for p in roots:
        name = os.path.basename(os.path.dirname(os.path.abspath(p)))
        scope = dict(base_scope, names=(name,))
        info.runs.setdefault((name,), None)
        check_package_file(report, p, info, scope, (), visited)
    info.runs = {k: v for k, v in info.runs.items() if v is not None
                 or len(k) == 1}
    # Packages nobody reaches still get the file-level check.
    for p in pkgs:
        if os.path.abspath(p) not in visited:
            name = os.path.basename(os.path.dirname(os.path.abspath(p)))
            check_package_file(report, p, PkgInfo(),
                               dict(base_scope, names=(name,)), (), visited)
    checked.extend(info.files)
    checked.extend(p for p in pkgs if p not in info.files)

    if len(trcs) == 1 and not report.errors():
        top = {k: v for k, v in info.runs.items() if v is not None}
        for k in [k for k in info.runs if len(k) == 1]:
            top[k] = Node("element", "package", 1, 1,
                          os.path.join(suite, k[0], "package.xml"))
        info.runs = top
        cross_check(report, trc_stats, trcs[0], info)

    print_report(report, checked, sys.stdout)
    return 1 if report.errors() else 0


if __name__ == "__main__":
    sys.exit(main())
