import yaml

document = 'test: !!python/object/apply:print ["HAI"]'
yaml.load(document)
yaml.load_all(document)
