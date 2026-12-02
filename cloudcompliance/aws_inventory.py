"""Read complete AWS inventories, including paginated responses."""


def list_items(client, operation: str, result_key: str, **kwargs) -> list:
    if client.can_paginate(operation):
        return [
            item
            for page in client.get_paginator(operation).paginate(**kwargs)
            for item in page.get(result_key, [])
        ]
    return getattr(client, operation)(**kwargs).get(result_key, [])
