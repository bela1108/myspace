from collections import namedtuple

from peewee import Alias
from peewee import CompositeKey
from peewee import Field
from peewee import ModelAlias
from peewee import ModelSelect
from peewee import SQL
from peewee import Select
from peewee import is_model
from peewee import fn


PublicGroupCounts = namedtuple('PublicGroupCounts',
                               ('groups', 'total', 'audit'))


def _field_alias(node, selection=()):
    alias = getattr(node, '_alias', None)
    if isinstance(alias, str) and alias:
        return alias
    name = getattr(node, 'name', None) if isinstance(node, Field) else None
    if not isinstance(name, str):
        name = None
    if name:
        return name
    for selected in selection:
        if isinstance(selected, Alias) and selected.node is node:
            selected_alias = selected._alias
            if isinstance(selected_alias, str) and selected_alias:
                return selected_alias
    raise ValueError('Expression group_by columns must define an alias.')


def _primary_key_fields(model):
    primary_key = model._meta.primary_key
    if primary_key is None or primary_key is False:
        raise ValueError('Query model must define a primary key.')
    if isinstance(primary_key, CompositeKey):
        return tuple(model._meta.fields[name]
                     for name in primary_key.field_names)
    return (primary_key,)


def _count_expression(query, object_model):
    primary_key_fields = _primary_key_fields(object_model)
    if len(primary_key_fields) == 1:
        target = _count_field(query, object_model, primary_key_fields[0])
    else:
        target = _count_field(
            query, object_model, primary_key_fields[0]).cast('VARCHAR')
        for field in primary_key_fields[1:]:
            target = target.concat('\x1f').concat(
                _count_field(query, object_model, field).cast('VARCHAR'))
    target = target.distinct()
    return fn.COUNT(target)


def _group_aliases(query):
    if not query._group_by:
        raise ValueError('Query must define one or more group_by columns.')
    group_columns = tuple(query._group_by)
    aliases = tuple(_field_alias(column, query._returning)
                    for column in group_columns)
    if len(set(aliases)) != len(aliases):
        raise ValueError('Grouping columns must have unique aliases.')
    return group_columns, aliases


def _validate_alias(value, name):
    if not isinstance(value, str) or not value:
        raise ValueError('%s must be a non-empty string.' % name)


def _model_aliases(query, object_model):
    aliases = []

    def visit(node):
        if isinstance(node, ModelAlias) and node.model == object_model:
            aliases.append(node)
        elif is_model(node) and node == object_model:
            aliases.append(node)
        if hasattr(node, 'lhs') and hasattr(node, 'rhs'):
            visit(node.lhs)
            visit(node.rhs)

    for source in query._from_list:
        visit(source)
    return aliases


def _count_field(query, object_model, field):
    aliases = _model_aliases(query, object_model)
    model_aliases = [alias for alias in aliases
                     if isinstance(alias, ModelAlias)]
    if len(model_aliases) > 1:
        raise ValueError('object_model is aliased multiple times.')
    if model_aliases:
        return getattr(model_aliases[0], field.name)
    return field


def _aggregate_source(query, object_model, count_alias, row_count_alias):
    if not isinstance(query, ModelSelect):
        raise ValueError('Query must be a ModelSelect instance.')
    if query._limit is not None or query._offset is not None:
        raise ValueError('Query cannot define limit or offset.')
    if not _model_aliases(query, object_model):
        raise ValueError('object_model must be included in the query.')

    group_columns, group_aliases = _group_aliases(query)
    object_count = _count_expression(query, object_model).alias(count_alias)
    row_count = fn.COUNT(SQL('1')).alias(row_count_alias)
    selection = tuple(column.alias(alias)
                      for column, alias in zip(group_columns, group_aliases))
    return (query.clone()
            .select(*(selection + (object_count, row_count)))
            .tuples())


def _public_groups(audit, group_aliases, count_alias, minimum_sample):
    source = audit.alias('privacy_audit')
    group_refs = tuple(getattr(source.c, alias) for alias in group_aliases)
    count_ref = getattr(source.c, count_alias)
    return (Select([source], group_refs + (count_ref,))
            .bind(audit._database)
            .where(count_ref >= minimum_sample)
            .order_by(*group_refs)
            .tuples())


def _public_total(public_groups, count_alias):
    source = public_groups.alias('privacy_groups')
    count_ref = getattr(source.c, count_alias)
    return (Select([source], [fn.COALESCE(fn.SUM(count_ref), 0)])
            .bind(public_groups._database)
            .tuples())


def public_group_counts(query, object_model, minimum_sample=5,
                        count_alias='object_count',
                        row_count_alias='row_count'):
    minimum_sample = int(minimum_sample)
    if minimum_sample < 1:
        raise ValueError('minimum_sample must be greater than zero.')
    _validate_alias(count_alias, 'count_alias')
    _validate_alias(row_count_alias, 'row_count_alias')
    if not is_model(object_model):
        raise ValueError('object_model must be a Model class.')
    if count_alias == row_count_alias:
        raise ValueError('count_alias and row_count_alias must differ.')

    audit = _aggregate_source(query, object_model, count_alias,
                              row_count_alias)
    _, group_aliases = _group_aliases(query)
    if count_alias in group_aliases or row_count_alias in group_aliases:
        raise ValueError('Count aliases cannot match group column aliases.')
    groups = _public_groups(audit, group_aliases, count_alias,
                            minimum_sample)
    total = _public_total(groups, count_alias)
    return PublicGroupCounts(groups, total, audit)
