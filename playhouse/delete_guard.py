import datetime
import uuid

from peewee import BooleanField
from peewee import DateField
from peewee import Entity
from peewee import Expression
from peewee import Field
from peewee import Negated
from peewee import NodeList
from peewee import OP
from peewee import SQL
from peewee import SqliteDatabase
from peewee import Value


class DeleteConditionError(ValueError):
    pass


class _UnsupportedExpression(DeleteConditionError):
    pass


def _scalar(value):
    if isinstance(value, Value):
        if value.multi:
            raise _UnsupportedExpression(
                'Multi-valued expressions are not supported.')
        return value.value
    return value


def _is_null_expression(expression):
    return (isinstance(expression, Expression) and
            expression.op in (OP.IS, OP.IS_NOT) and
            expression.rhs is None)


class DeleteConditionValidator(object):
    def __init__(self, model, fields=None):
        self.model = model
        if fields is None:
            self.fields = {
                field.name: field
                for field in model._meta.fields.values()
                if isinstance(field, (DateField, BooleanField))
            }
        else:
            self.fields = {}
            for field in fields:
                if field.model is not model:
                    raise DeleteConditionError(
                        '%s does not belong to %s.' % (field, model))
                if not isinstance(field, (DateField, BooleanField)):
                    raise DeleteConditionError(
                        'Only DateField and BooleanField are allowed.')
                self.fields[field.name] = field

    def validate(self, expression):
        self._validate(expression)
        return expression

    def evaluate_row(self, expression, row):
        return self._evaluate(expression, row)

    def _validate(self, node):
        if isinstance(node, Negated):
            return self._validate(node.node)
        if isinstance(node, Field):
            field = self._field(node)
            if not isinstance(field, BooleanField):
                raise _UnsupportedExpression(
                    'Only boolean fields may be used as bare predicates.')
            return
        if not isinstance(node, Expression):
            raise _UnsupportedExpression(
                'Expression contains an unsupported node: %r.' % node)
        if node.op in (OP.AND, OP.OR):
            self._validate(node.lhs)
            self._validate(node.rhs)
            return
        if not isinstance(node.lhs, Field):
            raise _UnsupportedExpression(
                'Only direct field predicates are supported.')
        field = self._field(node.lhs)
        if _is_null_expression(node):
            return
        if isinstance(field, DateField):
            self._validate_date(node)
        elif isinstance(field, BooleanField):
            self._validate_boolean(node)
        else:
            raise _UnsupportedExpression('Unsupported field: %r.' % field)

    def _validate_date(self, expression):
        if expression.op == OP.BETWEEN:
            if (not isinstance(expression.rhs, NodeList) or
                    len(expression.rhs.nodes) != 3):
                raise _UnsupportedExpression('Unsupported BETWEEN expression.')
            low_node, separator, high_node = expression.rhs.nodes
            if not (isinstance(separator, SQL) and separator.sql == 'AND'):
                raise _UnsupportedExpression('Unsupported BETWEEN expression.')
            self._date_scalar(low_node)
            self._date_scalar(high_node)
            return
        if expression.op not in (
                OP.LT, OP.LTE, OP.GT, OP.GTE, OP.EQ, OP.NE):
            raise _UnsupportedExpression(
                'Unsupported date operator: %s.' % expression.op)
        if _scalar(expression.rhs) is None:
            raise _UnsupportedExpression(
                'Use is_null() for SQL NULL state checks.')
        self._date_scalar(expression.rhs)

    def _date_scalar(self, node):
        value = _scalar(node)
        if not isinstance(value, datetime.date):
            raise _UnsupportedExpression(
                'Date comparisons require a datetime.date value.')

    def _validate_boolean(self, expression):
        if expression.op not in (OP.EQ, OP.NE):
            raise _UnsupportedExpression(
                'Unsupported boolean operator: %s.' % expression.op)
        value = _scalar(expression.rhs)
        if value is None:
            raise _UnsupportedExpression(
                'Use is_null() for SQL NULL state checks.')
        if not isinstance(value, bool):
            raise _UnsupportedExpression(
                'Boolean comparisons require True or False.')

    def _evaluate(self, node, row):
        if isinstance(node, Negated):
            value = self._evaluate(node.node, row)
            return None if value is None else not value

        if isinstance(node, Expression):
            return self._evaluate_expression(node, row)

        if isinstance(node, Field):
            field = self._field(node)
            if isinstance(field, BooleanField):
                return self._row_value(field, row)

        raise _UnsupportedExpression(
            'Expression contains an unsupported node: %r.' % node)

    def _evaluate_expression(self, expression, row):
        op = expression.op

        if op == OP.AND:
            left = self._evaluate(expression.lhs, row)
            if left is False:
                return False
            right = self._evaluate(expression.rhs, row)
            if right is False:
                return False
            if left is None or right is None:
                return None
            return True

        if op == OP.OR:
            left = self._evaluate(expression.lhs, row)
            if left is True:
                return True
            right = self._evaluate(expression.rhs, row)
            if right is True:
                return True
            if left is None or right is None:
                return None
            return False

        if not isinstance(expression.lhs, Field):
            raise _UnsupportedExpression(
                'Only direct field predicates are supported.')

        field = self._field(expression.lhs)

        if _is_null_expression(expression):
            value = self._row_value(field, row)
            return value is None if expression.op == OP.IS else value is not None

        if isinstance(field, DateField):
            return self._evaluate_date(field, expression, row)

        if isinstance(field, BooleanField):
            return self._evaluate_boolean(field, expression, row)

        raise _UnsupportedExpression('Unsupported field: %r.' % field)

    def _evaluate_date(self, field, expression, row):
        if expression.op == OP.BETWEEN:
            lhs = self._row_value(field, row)
            if lhs is None:
                return None
            if isinstance(lhs, datetime.datetime):
                lhs = lhs.date()
            if not isinstance(lhs, datetime.date):
                raise _UnsupportedExpression(
                    'Date field %s contains a non-date value.' % field.name)
            return self._evaluate_between(field, expression, row, lhs)

        rhs = _scalar(expression.rhs)
        if rhs is None:
            raise _UnsupportedExpression(
                'Use is_null() for SQL NULL state checks.')
        if not isinstance(rhs, datetime.date):
            raise _UnsupportedExpression(
                'Date comparisons require a datetime.date value.')
        if isinstance(rhs, datetime.datetime):
            rhs = rhs.date()

        lhs = self._row_value(field, row)
        if lhs is None:
            return None
        if isinstance(lhs, datetime.datetime):
            lhs = lhs.date()
        if not isinstance(lhs, datetime.date):
            raise _UnsupportedExpression(
                'Date field %s contains a non-date value.' % field.name)

        if expression.op == OP.LT:
            return lhs < rhs
        if expression.op == OP.LTE:
            return lhs <= rhs
        if expression.op == OP.GT:
            return lhs > rhs
        if expression.op == OP.GTE:
            return lhs >= rhs
        if expression.op == OP.EQ:
            return lhs == rhs
        if expression.op == OP.NE:
            return lhs != rhs

        raise _UnsupportedExpression(
            'Unsupported date operator: %s.' % expression.op)

    def _evaluate_between(self, field, expression, row, lhs):
        if (not isinstance(expression.rhs, NodeList) or
                len(expression.rhs.nodes) != 3):
            raise _UnsupportedExpression('Unsupported BETWEEN expression.')
        low_node, separator, high_node = expression.rhs.nodes
        if not (isinstance(separator, SQL) and
                separator.sql == 'AND'):
            raise _UnsupportedExpression('Unsupported BETWEEN expression.')
        low = _scalar(low_node)
        high = _scalar(high_node)
        if not (isinstance(low, datetime.date) and
                isinstance(high, datetime.date)):
            raise _UnsupportedExpression(
                'BETWEEN requires two datetime.date values.')
        low = low.date() if isinstance(low, datetime.datetime) else low
        high = high.date() if isinstance(high, datetime.datetime) else high
        return low <= lhs <= high

    def _evaluate_boolean(self, field, expression, row):
        rhs = _scalar(expression.rhs)
        if rhs is None:
            raise _UnsupportedExpression(
                'Use is_null() for SQL NULL state checks.')
        if not isinstance(rhs, bool):
            raise _UnsupportedExpression(
                'Boolean comparisons require True or False.')

        value = self._row_value(field, row)
        if value is None:
            return None
        if not isinstance(value, bool):
            raise _UnsupportedExpression(
                'Boolean field %s contains a non-boolean value.' %
                field.name)

        if expression.op == OP.EQ:
            return value == rhs
        if expression.op == OP.NE:
            return value != rhs

        raise _UnsupportedExpression(
            'Unsupported boolean operator: %s.' % expression.op)

    def _field(self, field):
        if field.model is not self.model:
            raise _UnsupportedExpression(
                '%s does not belong to %s.' % (field, self.model))
        allowed = self.fields.get(field.name)
        if allowed is None or allowed is not field:
            raise _UnsupportedExpression(
                'Field %s is not allowed by this delete guard.' % field.name)
        return field

    def _row_value(self, field, row):
        if field.name not in row:
            raise _UnsupportedExpression(
                'Probe row is missing field %s.' % field.name)
        return row[field.name]


def validate_delete_condition(model, expression, fields=None):
    try:
        DeleteConditionValidator(model, fields).validate(expression)
    except _UnsupportedExpression as exc:
        raise DeleteConditionError(str(exc))
    return expression


def evaluate_delete_condition(model, expression, row=None, fields=None):
    if row is None:
        return validate_delete_condition(model, expression, fields)
    try:
        return DeleteConditionValidator(model, fields).evaluate_row(
            expression, row)
    except _UnsupportedExpression as exc:
        raise DeleteConditionError(str(exc))


def _rewrite_fields(node, field_map):
    if isinstance(node, Field):
        return field_map.get(node, node)
    if isinstance(node, Negated):
        return Negated(_rewrite_fields(node.node, field_map))
    if isinstance(node, Expression):
        return Expression(
            _rewrite_fields(node.lhs, field_map),
            node.op,
            _rewrite_fields(node.rhs, field_map),
            node.flat)
    if isinstance(node, NodeList):
        return NodeList(
            [_rewrite_fields(child, field_map) for child in node.nodes],
            node.glue,
            node.parens)
    if isinstance(node, Value):
        if node.multi:
            value = Value(node.value, node.converter, False)
            value.multi = True
            value.values = [_rewrite_fields(child, field_map)
                            for child in node.values]
            return value
        return node
    return node


def _temporary_probe_model(model):
    class Meta(object):
        database = model._meta.database
        table_name = 'delete_guard_probe_%s' % uuid.uuid4().hex
        temporary = True

    attributes = {'__module__': model.__module__, 'Meta': Meta}
    for name, field in model._meta.fields.items():
        attributes[name] = field.clone()
    return type(model.__name__ + 'DeleteGuardProbe', (model,), attributes)


def _selected_ids(rows, primary_key_name):
    return {row[primary_key_name]: row for row in rows}


def _cursor_dicts(cursor):
    columns = [column[0] for column in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def compare_delete_rules(database, model, expression, sql_condition,
                         probe_rows, sql_params=None, fields=None):
    validator = DeleteConditionValidator(model, fields)
    validator.validate(expression)

    if not probe_rows:
        raise DeleteConditionError(
            'At least one probe row is required to verify delete rules.')
    if model._meta.composite_key:
        raise DeleteConditionError(
            'Rule comparison requires a model with a single primary key.')
    if not isinstance(database, SqliteDatabase):
        raise DeleteConditionError(
            'SQL rule probes are only supported on SqliteDatabase.')
    if model._meta.database is not database:
        raise DeleteConditionError(
            'The model is not bound to the supplied database.')
    primary_key_name = model._meta.primary_key.name
    allowed_names = set(model._meta.fields)
    probe_ids = set()
    for probe_row in probe_rows:
        if set(probe_row) != allowed_names:
            raise DeleteConditionError(
                'Each probe row must contain exactly the model fields.')
        if probe_row[primary_key_name] in probe_ids:
            raise DeleteConditionError(
                'Probe rows must have unique primary-key values.')
        probe_ids.add(probe_row[primary_key_name])

    probe_model = _temporary_probe_model(model)
    field_map = {
        model._meta.fields[name]: probe_model._meta.fields[name]
        for name in model._meta.fields
    }
    probe_expression = _rewrite_fields(expression, field_map)

    database.create_tables([probe_model])
    try:
        probe_model.insert_many(probe_rows).execute()
        orm_rows = _selected_ids(
            probe_model.select().where(probe_expression).dicts().execute(),
            primary_key_name)
        table = probe_model._meta.table_name
        raw_query = (
            'SELECT * FROM %s WHERE %s' %
            (database.get_sql_context().sql(Entity(table)).query()[0],
             sql_condition))
        try:
            cursor = database.execute_sql(raw_query, sql_params)
            raw_rows = _selected_ids(
                _cursor_dicts(cursor), primary_key_name)
        except Exception as exc:
            raise DeleteConditionError(
                'Raw SQL rule could not be verified: %s' % exc) from exc

        probe_rows_by_id = _selected_ids(probe_rows, primary_key_name)

        mismatches = []
        all_ids = set(orm_rows) | set(raw_rows)
        for row_id in sorted(all_ids):
            if row_id not in orm_rows or row_id not in raw_rows:
                mismatches.append({
                    primary_key_name: row_id,
                    'row': probe_rows_by_id[row_id],
                    'orm_selected': row_id in orm_rows,
                    'sql_selected': row_id in raw_rows,
                    'orm_protected': row_id not in orm_rows,
                    'sql_protected': row_id not in raw_rows,
                })
        return mismatches
    finally:
        probe_model.drop_table(safe=False)


def build_delete_plan(database, model, expression, sql_condition=None,
                      probe_rows=None, sql_params=None, fields=None):
    if probe_rows is not None and sql_condition is not None:
        mismatches = compare_delete_rules(
            database, model, expression, sql_condition, probe_rows,
            sql_params, fields)
        if mismatches:
            raise DeleteConditionError(
                'ORM and SQL rules do not select the same rows: %r' %
                mismatches)
    else:
        validate_delete_condition(model, expression, fields)
        if model._meta.database is not database:
            raise DeleteConditionError(
                'The model is not bound to the supplied database.')

    return model.delete().where(expression)
