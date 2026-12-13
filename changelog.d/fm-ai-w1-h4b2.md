type: added

The Python plugin now resolves calls on Django model instances and QuerySets obtained through `Model.objects` (or another attribute holding a Django `Manager` subclass), so method calls on the results of `.get()`, `.first()`, `.last()`, `.create()`, `.earliest()`, `.latest()`, `get_or_create()`/`update_or_create()`, chained QuerySet methods such as `.filter().order_by()`, `for` loops over QuerySets, and `get_object_or_404`/`get_list_or_404` now produce call edges to the model's methods. Custom manager methods with a return annotation are followed too.
