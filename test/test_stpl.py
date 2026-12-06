# -*- coding: utf-8 -*-
from __future__ import with_statement
import unittest
from bottle import (SimpleTemplate, TemplateError, TemplateHelperRegistry,
                    view, template, touni, tob, html_quote)
import re, os
import traceback
from .tools import chdir


class TestSimpleTemplate(unittest.TestCase):
    def assertRenders(self, tpl, to, *args, **vars):
        if isinstance(tpl, str):
            tpl = SimpleTemplate(tpl, lookup=[os.path.join(os.path.dirname(__file__), 'views')])
        self.assertEqual(touni(to), tpl.render(*args, **vars))

    def test_string(self):
        """ Templates: Parse string"""
        self.assertRenders('start {{var}} end', 'start var end', var='var')

    def test_self_as_variable_name(self):
        self.assertRenders('start {{self}} end', 'start var end', {'self':'var'})

    def test_file(self):
        with chdir(__file__):
            t = SimpleTemplate(name='./views/stpl_simple.tpl', lookup=['.'])
            self.assertRenders(t, 'start var end\n', var='var')

    def test_name(self):
        with chdir(__file__):
            t = SimpleTemplate(name='stpl_simple', lookup=['./views/'])
            self.assertRenders(t, 'start var end\n', var='var')

    def test_unicode(self):
        self.assertRenders('start {{var}} end', 'start äöü end', var=touni('äöü'))
        self.assertRenders('start {{var}} end', 'start äöü end', var=tob('äöü'))

    def test_unicode_code(self):
        """ Templates: utf8 code in file"""
        with chdir(__file__):
            t = SimpleTemplate(name='./views/stpl_unicode.tpl', lookup=['.'])
            self.assertRenders(t, 'start ñç äöü end\n', var=touni('äöü'))

    def test_import(self):
        """ Templates: import statement"""
        t = '%from base64 import b64encode\nstart {{b64encode(var.encode("ascii") if hasattr(var, "encode") else var)}} end'
        self.assertRenders(t, 'start dmFy end', var='var')

    def test_data(self):
        """ Templates: Data representation """
        t = SimpleTemplate('<{{var}}>')
        self.assertRenders('<{{var}}>', '<True>', var=True)
        self.assertRenders('<{{var}}>', '<False>', var=False)
        self.assertRenders('<{{var}}>', '<>', var=None)
        self.assertRenders('<{{var}}>', '<0>', var=0)
        self.assertRenders('<{{var}}>', '<5>', var=5)
        self.assertRenders('<{{var}}>', '<b>', var=tob('b'))
        self.assertRenders('<{{var}}>', '<1.0>', var=1.0)
        self.assertRenders('<{{var}}>', '<[1, 2]>', var=[1,2])

    def test_htmlutils_quote(self):
        self.assertEqual('"&lt;&#039;&#13;&#10;&#9;&quot;\\&gt;"', html_quote('<\'\r\n\t"\\>'));

    def test_escape(self):
        self.assertRenders('<{{var}}>', '<b>', var='b')
        self.assertRenders('<{{var}}>', '<&lt;&amp;&gt;>',var='<&>')

    def test_noescape(self):
        self.assertRenders('<{{!var}}>', '<b>',   var='b')
        self.assertRenders('<{{!var}}>', '<<&>>', var='<&>')

    def test_noescape_setting(self):
        t = SimpleTemplate('<{{var}}>', noescape=True)
        self.assertRenders(t, '<b>', var='b')
        self.assertRenders(t, '<<&>>', var='<&>')
        t = SimpleTemplate('<{{!var}}>', noescape=True)
        self.assertRenders(t, '<b>', var='b')
        self.assertRenders(t, '<&lt;&amp;&gt;>', var='<&>')

    def test_blocks(self):
        """ Templates: Code blocks and loops """
        t = "start\n%for i in l:\n{{i}} \n%end\nend"
        self.assertRenders(t, 'start\n1 \n2 \n3 \nend', l=[1,2,3])
        self.assertRenders(t, 'start\nend', l=[])
        t = "start\n%if i:\n{{i}} \n%end\nend"
        self.assertRenders(t, 'start\nTrue \nend', i=True)
        self.assertRenders(t, 'start\nend', i=False)

    def test_elsebug(self):
        ''' Whirespace between block keyword and colon is allowed '''
        self.assertRenders("%if 1:\nyes\n%else:\nno\n%end\n", "yes\n")
        self.assertRenders("%if 1:\nyes\n%else     :\nno\n%end\n", "yes\n")

    def test_commentbug(self):
        ''' A "#" sign within an string is not a comment '''
        self.assertRenders("%if '#':\nyes\n%end\n", "yes\n")

    def test_multiline(self):
        ''' Block statements with non-terminating newlines '''
        self.assertRenders("%if 1\\\n%and 1:\nyes\n%end\n", "yes\n")

    def test_newline_in_parameterlist(self):
        ''' Block statements with non-terminating newlines in list '''
        self.assertRenders("%a=[1,\n%2]\n{{len(a)}}", "2")

    def test_dedentbug(self):
        ''' One-Line dednet blocks should not change indention '''
        t = '%if x: a="if"\n%else: a="else"\n%end\n{{a}}'
        self.assertRenders(t, "if", x=True)
        self.assertRenders(t, "else", x=False)
        t = '%if x:\n%a="if"\n%else: a="else"\n%end\n{{a}}'
        self.assertRenders(t, "if", x=True)
        self.assertRenders(t, "else", x=False)
        t = SimpleTemplate('%if x: a="if"\n%else: a="else"\n%end')
        self.assertRaises(NameError, t.render)

    def test_onelinebugs(self):
        ''' One-Line blocks should not change indention '''
        t = '%if x:\n%a=1\n%end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        t = '%if x: a=1; end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        t = '%if x:\n%a=1\n%else:\n%a=2\n%end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        self.assertRenders(t, "2", x=False)
        t = '%if x:   a=1\n%else:\n%a=2\n%end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        self.assertRenders(t, "2", x=False)
        t = '%if x:\n%a=1\n%else:   a=2; end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        self.assertRenders(t, "2", x=False)
        t = '%if x:   a=1\n%else:   a=2; end\n{{a}}'
        self.assertRenders(t, "1", x=True)
        self.assertRenders(t, "2", x=False)

    def test_onelineblocks(self):
        """ Templates: one line code blocks """
        t = "start\n%a=''\n%for i in l: a += str(i); end\n{{a}}\nend"
        self.assertRenders(t, 'start\n123\nend', l=[1,2,3])
        self.assertRenders(t, 'start\n\nend', l=[])

    def test_escaped_codelines(self):
        self.assertRenders('\\% test', '% test')
        self.assertRenders('\\%% test', '%% test')
        self.assertRenders('    \\% test', '    % test')

    def test_nobreak(self):
        """ Templates: Nobreak statements"""
        self.assertRenders("start\\\\\n%pass\nend", 'startend')

    def test_nonobreak(self):
        """ Templates: Escaped nobreak statements"""
        self.assertRenders("start\\\\\n\\\\\n%pass\nend", 'start\\\\\nend')

    def test_include(self):
        """ Templates: Include statements"""
        with chdir(__file__):
            t = SimpleTemplate(name='stpl_include', lookup=['./views/'])
            self.assertRenders(t, 'before\nstart var end\nafter\n', var='var')

    def test_rebase(self):
        """ Templates: %rebase and method passing """
        with chdir(__file__):
            t = SimpleTemplate(name='stpl_t2main', lookup=['./views/'])
            result='+base+\n+main+\n!1234!\n+include+\n-main-\n+include+\n-base-\n'
            self.assertRenders(t, result, content='1234')

    def test_get(self):
        self.assertRenders('{{get("x", "default")}}', '1234', x='1234')
        self.assertRenders('{{get("x", "default")}}', 'default')

    def test_setdefault(self):
        t = '%setdefault("x", "default")\n{{x}}'
        self.assertRenders(t, '1234', x='1234')
        self.assertRenders(t, 'default')

    def test_defnied(self):
        self.assertRenders('{{x if defined("x") else "no"}}', 'yes', x='yes')
        self.assertRenders('{{x if defined("x") else "no"}}', 'no')

    def test_notfound(self):
        """ Templates: Unavailable templates"""
        self.assertRaises(TemplateError, SimpleTemplate, name="abcdef", lookup=['.'])

    def test_error(self):
        """ Templates: Exceptions"""
        self.assertRaises(SyntaxError, lambda: SimpleTemplate('%for badsyntax').co)
        self.assertRaises(IndexError, SimpleTemplate('{{i[5]}}', lookup=['.']).render, i=[0])

    def test_winbreaks(self):
        """ Templates: Test windows line breaks """
        self.assertRenders('%var+=1\r\n{{var}}\r\n', '6\r\n', var=5)

    def test_winbreaks_end_bug(self):
        d = { 'test': [ 1, 2, 3 ] }
        self.assertRenders('%for i in test:\n{{i}}\n%end\n', '1\n2\n3\n', **d)
        self.assertRenders('%for i in test:\n{{i}}\r\n%end\n', '1\r\n2\r\n3\r\n', **d)
        self.assertRenders('%for i in test:\r\n{{i}}\n%end\r\n', '1\n2\n3\n', **d)
        self.assertRenders('%for i in test:\r\n{{i}}\r\n%end\r\n', '1\r\n2\r\n3\r\n', **d)

    def test_commentonly(self):
        """ Templates: Commentd should behave like code-lines (e.g. flush text-lines) """
        t = SimpleTemplate('...\n%#test\n...')
        self.assertNotEqual('#test', t.code.splitlines()[0])

    def test_template_shortcut(self):
        result = template('start {{var}} end', var='middle')
        self.assertEqual(touni('start middle end'), result)

    def test_view_decorator(self):
        @view('start {{var}} end')
        def test():
            return dict(var='middle')
        self.assertEqual(touni('start middle end'), test())

    def test_view_decorator_issue_407(self):
        with chdir(__file__):
            @view('stpl_no_vars')
            def test():
                pass
            self.assertEqual(touni('hihi'), test())
            @view('aaa {{x}}', x='bbb')
            def test2():
                pass
            self.assertEqual(touni('aaa bbb'), test2())

    def test_global_config(self):
        SimpleTemplate.global_config('meh', 1)
        t = SimpleTemplate('anything')
        self.assertEqual(touni('anything'), t.render())

    def test_bug_no_whitespace_before_stmt(self):
        self.assertRenders('\n{{var}}', '\nx', var='x')

    def test_bug_block_keywords_eat_prefixed_code(self):
        ''' #595: Everything before an 'if' statement is removed, resulting in
            SyntaxError. '''
        tpl = "% m = 'x' if True else 'y'\n{{m}}"
        self.assertRenders(tpl, 'x')


class TestTemplateHelpers(unittest.TestCase):
    """ Purpose-aware helper resolution (internal vs. external reports). """

    VIEWS = os.path.join(os.path.dirname(__file__), 'views')

    def setUp(self):
        self.calls = []
        self.registry = TemplateHelperRegistry()
        self.registry.register('money', self._money_internal,
                               purpose='internal')
        self.registry.register('money', self._money_external,
                               purpose='external')

    def _money_internal(self, amount):
        self.calls.append(('internal', amount))
        return 'INT $%.2f rate=%.3f' % (amount, 7.123)

    def _money_external(self, amount):
        self.calls.append(('external', amount))
        return 'EXT $%.2f' % amount

    def render(self, source, purpose, **kwargs):
        tpl = SimpleTemplate(source, lookup=[self.VIEWS])
        return tpl.render(purpose=purpose, helpers=self.registry, **kwargs)

    def test_purpose_selects_helper_and_records_calls(self):
        tpl = SimpleTemplate('{{money(100)}}', lookup=[self.VIEWS])
        internal = tpl.render(purpose='internal', helpers=self.registry)
        external = tpl.render(purpose='external', helpers=self.registry)
        self.assertEqual(touni('INT $100.00 rate=7.123'), internal)
        self.assertEqual(touni('EXT $100.00'), external)
        self.assertEqual([('internal', 100), ('external', 100)], self.calls)

    def test_interleaved_reports_use_distinct_helpers_and_bytes(self):
        tpl = SimpleTemplate('amount={{money(100)}}', lookup=[self.VIEWS])
        first = tpl.render(purpose='internal', helpers=self.registry)
        second = tpl.render(purpose='external', helpers=self.registry)
        third = tpl.render(purpose='internal', helpers=self.registry)
        self.assertEqual(b'amount=INT $100.00 rate=7.123', tob(first))
        self.assertEqual(b'amount=EXT $100.00', tob(second))
        self.assertEqual(b'amount=INT $100.00 rate=7.123', tob(third))
        self.assertEqual([('internal', 100), ('external', 100),
                          ('internal', 100)], self.calls)

    def test_compiled_syntax_artifact_is_reused_across_purposes(self):
        tpl = SimpleTemplate('{{money(1)}}', lookup=[self.VIEWS])
        compiled = tpl.co
        tpl.render(purpose='internal', helpers=self.registry)
        tpl.render(purpose='external', helpers=self.registry)
        tpl.render(purpose='internal', helpers=self.registry)
        self.assertIs(compiled, tpl.co)

    def test_external_render_cannot_see_internal_helper(self):
        external_only = TemplateHelperRegistry()
        external_only.register('money', self._money_external,
                               purpose='external')
        tpl = SimpleTemplate('{{money(1)}}', lookup=[self.VIEWS])
        self.assertRaises(NameError, tpl.render, purpose='internal',
                          helpers=external_only)
        self.assertEqual([], self.calls)
        self.assertRaises(TemplateError, external_only.resolve, 'money',
                          'internal')

    def test_render_context_cannot_override_registered_helper(self):
        out = self.render('{{money(1)}}', 'external',
                          money=lambda amount: 'LEAK')
        self.assertEqual(touni('EXT $1.00'), out)
        self.assertEqual([('external', 1)], self.calls)

    def test_global_helper_is_fallback_and_overridable_by_purpose(self):
        registry = TemplateHelperRegistry()
        registry.register('money', self._money_external)
        tpl = SimpleTemplate('{{money(2)}}', lookup=[self.VIEWS])
        self.assertEqual(touni('EXT $2.00'),
                         tpl.render(purpose='internal', helpers=registry))
        registry.register('money', self._money_internal, purpose='internal')
        self.assertEqual(touni('INT $2.00 rate=7.123'),
                         tpl.render(purpose='internal', helpers=registry))
        self.assertEqual(touni('EXT $2.00'),
                         tpl.render(purpose='external', helpers=registry))

    def test_reregistered_helper_is_used_after_redeploy(self):
        tpl = SimpleTemplate('{{money(9)}}', lookup=[self.VIEWS])
        self.registry.register('money', lambda amount: 'EXT2 $%.2f' % amount,
                               purpose='external')
        self.assertEqual(touni('EXT2 $9.00'),
                         tpl.render(purpose='external', helpers=self.registry))
        self.assertEqual(touni('INT $9.00 rate=7.123'),
                         tpl.render(purpose='internal', helpers=self.registry))

    def test_include_inherits_purpose_and_helpers(self):
        with chdir(__file__):
            tpl = SimpleTemplate(name='stpl_helper_include',
                                 lookup=['./views/'])
            internal = tpl.render(purpose='internal', helpers=self.registry)
            external = tpl.render(purpose='external', helpers=self.registry)
        self.assertEqual(touni('before INT $5.00 rate=7.123\n'
                               'child INT $7.00 rate=7.123\nafter\n'),
                         internal)
        self.assertEqual(touni('before EXT $5.00\nchild EXT $7.00\nafter\n'),
                         external)
        self.assertEqual([('internal', 5), ('internal', 7),
                          ('external', 5), ('external', 7)], self.calls)

    def test_rebase_inherits_purpose_and_helpers(self):
        with chdir(__file__):
            tpl = SimpleTemplate(name='stpl_helper_rebase',
                                 lookup=['./views/'])
            out = tpl.render(purpose='internal', helpers=self.registry)
        self.assertIn(touni('BASE[inner INT $2.00 rate=7.123'), out)
        self.assertIn(touni('money=INT $1.00 rate=7.123'), out)
        self.assertEqual([('internal', 2), ('internal', 1)], self.calls)

    def test_template_shortcut_passes_purpose_and_registry(self):
        out = template('{{money(3)}}', template_purpose='external',
                       template_helpers=self.registry)
        self.assertEqual(touni('EXT $3.00'), out)
        self.assertEqual([('external', 3)], self.calls)

    def test_unregister_unknown_helper_raises(self):
        self.assertRaises(TemplateError, self.registry.unregister, 'money',
                          'public')
        self.registry.unregister('money', purpose='external')
        self.assertRaises(TemplateError, self.registry.resolve, 'money',
                          'external')
        self.assertEqual(self._money_internal,
                         self.registry.resolve('money', 'internal'))

    def test_module_registry_is_used_by_default(self):
        from bottle import TEMPLATE_HELPERS
        try:
            TEMPLATE_HELPERS.register('money', self._money_external)
            tpl = SimpleTemplate('{{money(6)}}', lookup=[self.VIEWS])
            self.assertEqual(touni('EXT $6.00'), tpl.render())
            self.assertEqual(touni('EXT $6.00'),
                             tpl.render(purpose='internal'))
            TEMPLATE_HELPERS.register('money', self._money_internal,
                                      purpose='internal')
            self.assertEqual(touni('INT $6.00 rate=7.123'),
                             tpl.render(purpose='internal'))
        finally:
            TEMPLATE_HELPERS.unregister('money')
            TEMPLATE_HELPERS.unregister('money', purpose='internal')


class TestSTPLDir(unittest.TestCase):
    def fix_ident(self, string):
        lines = string.splitlines(True)
        if not lines: return string
        if not lines[0].strip(): lines.pop(0)
        whitespace = re.match('([ \t]*)', lines[0]).group(0)
        if not whitespace: return string
        for i in range(len(lines)):
            lines[i] = lines[i][len(whitespace):]
        return lines[0][:0].join(lines)

    def assertRenders(self, source, result, syntax=None, *args, **vars):
        source = self.fix_ident(source)
        result = self.fix_ident(result)
        tpl = SimpleTemplate(source, syntax=syntax)
        try:
            tpl.co
            self.assertEqual(touni(result), tpl.render(*args, **vars))
        except SyntaxError:
            self.fail('Syntax error in template:\n%s\n\nTemplate code:\n##########\n%s\n##########' %
                     (traceback.format_exc(), tpl.code))

    def test_multiline_block(self):
        source = '''
            <% a = 5
            b = 6
            c = 7 %>
            {{a+b+c}}
        '''; result = '''
            18
        '''
        self.assertRenders(source, result)
        source_wineol = '<% a = 5\r\nb = 6\r\nc = 7\r\n%>\r\n{{a+b+c}}'
        result_wineol = '18'
        self.assertRenders(source_wineol, result_wineol)

    def test_multiline_ignore_eob_in_string(self):
        source = '''
            <% x=5 # a comment
               y = '%>' # a string
               # this is still code
               # lets end this %>
            {{x}}{{!y}}
        '''; result = '''
            5%>
        '''
        self.assertRenders(source, result)

    def test_multiline_find_eob_in_comments(self):
        source = '''
            <% # a comment
               # %> ignore because not end of line
               # this is still code
               x=5
               # lets end this here %>
            {{x}}
        '''; result = '''
            5
        '''
        self.assertRenders(source, result)

    def test_multiline_indention(self):
        source = '''
            <%   if True:
                   a = 2
                     else:
                       a = 0
                         end
            %>
            {{a}}
        '''; result = '''
            2
        '''
        self.assertRenders(source, result)

    def test_multiline_eob_after_end(self):
        source = '''
            <%   if True:
                   a = 2
                 end %>
            {{a}}
        '''; result = '''
            2
        '''
        self.assertRenders(source, result)

    def test_multiline_eob_in_single_line_code(self):
        # eob must be a valid python expression to allow this test.
        source = '''
            cline eob=5; eob
            xxx
        '''; result = '''
            xxx
        '''
        self.assertRenders(source, result, syntax='sob eob cline foo bar')

    def test_multiline_strings_in_code_line(self):
        source = '''
            % a = """line 1
                  line 2"""
            {{a}}
        '''; result = '''
            line 1
                  line 2
        '''
        self.assertRenders(source, result)

    def test_multiline_comprehensions_in_code_line(self):
        self.assertRenders(source='''
            % a = [
            %    (i + 1)
            %    for i in range(5)
            %    if i%2 == 0
            % ]
            {{a}}
        ''', result='''
            [1, 3, 5]
        ''')


    def test_end_keyword_on_same_line(self):
        self.assertRenders('''
            % if 1:
            %    1; end
            foo
        ''', '''
            foo
        ''')
