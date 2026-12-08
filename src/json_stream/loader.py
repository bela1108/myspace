from json_stream.base import StreamingJSONBase, TokenType
from json_stream.cursor import ReplayableTokenStream
from json_stream.iterators import ensure_file
from json_stream.select_tokenizer import default_tokenizer
from json_stream.tokenizer import Tokenizer


def load(fp_or_iterable, persistent=False, tokenizer=default_tokenizer, checkpoints=False, **tokenizer_kwargs):
    try:
        return next(load_many(fp_or_iterable, persistent, tokenizer, checkpoints, **tokenizer_kwargs))
    except StopIteration:
        raise ValueError('No JSON value found') from None


def load_many(fp_or_iterable, persistent=False, tokenizer=default_tokenizer, checkpoints=False, **tokenizer_kwargs):
    fp = ensure_file(fp_or_iterable)
    if checkpoints:
        if tokenizer is default_tokenizer:
            tokenizer = Tokenizer
        token_stream = ReplayableTokenStream(fp, tokenizer, **tokenizer_kwargs)
    else:
        token_stream = tokenizer(fp, **tokenizer_kwargs)
    for token_type, token in token_stream:
        if token_type == TokenType.OPERATOR:
            data = StreamingJSONBase.factory(token, token_stream, persistent)
            yield data
            data.read_all()
        else:
            yield token
