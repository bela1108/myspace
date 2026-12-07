"""Point-in-time visibility helpers for separately versioned tables."""

from functools import reduce

from peewee import SQL
from peewee import fn


class TemporalRange(object):
    def __init__(self, model, valid_from, valid_to=None):
        self.model = model
        self.valid_from = valid_from
        self.valid_to = valid_to

    def active_at(self, as_of, model=None):
        model = model or self.model
        valid_from = getattr(model, self.valid_from.name)
        expression = valid_from <= as_of
        if self.valid_to is not None:
            valid_to = getattr(model, self.valid_to.name)
            expression &= valid_to.is_null() | (valid_to > as_of)
        return expression


class TemporalVisibility(object):
    def __init__(self, data, authorization, key, authorized, null_default=False):
        self.data = data
        self.authorization = authorization
        self.key = key
        self.authorized = authorized
        self.null_default = null_default

    def _key_expression(self, authorization_model, data_model):
        if isinstance(self.key, (list, tuple)):
            if not self.key:
                raise ValueError('At least one key field is required.')
            expressions = [
                self._compare(authorization_model, data_model, item)
                for item in self.key]
            return reduce(lambda left, right: left & right, expressions)
        return self._compare(authorization_model, data_model, self.key)

    def _compare(self, authorization_model, data_model, key):
        if isinstance(key, tuple):
            authorization_key, data_key = key
        else:
            authorization_key = data_key = key
        return getattr(authorization_model, authorization_key) == getattr(
            data_model, data_key)

    def _authorization_query(self, as_of, data_model):
        authorization_model = self.authorization.model
        return authorization_model.select(SQL('1')).where(
            self.authorization.active_at(as_of, authorization_model),
            self._key_expression(authorization_model, data_model),
            self.authorized(authorization_model))

    def _authorization_exists(self, as_of, data_model):
        return fn.EXISTS(self._authorization_query(as_of, data_model))

    def _visibility_expression(self, as_of, data_model):
        expression = self._authorization_exists(as_of, data_model)
        if self.null_default:
            authorization_model = self.authorization.model
            has_authorization = authorization_model.select(
                SQL('1')).where(
                    self.authorization.active_at(
                        as_of, authorization_model),
                    self._key_expression(authorization_model, data_model))
            expression |= ~fn.EXISTS(has_authorization)
        return expression

    def subquery(self, as_of):
        query = self.data.model.select().where(
            self.data.active_at(as_of, self.data.model),
            self._visibility_expression(as_of, self.data.model))
        return query

    def apply(self, query, as_of):
        data_model = query.model
        return query.where(
            self.data.active_at(as_of, query.model),
            self._visibility_expression(as_of, data_model))
