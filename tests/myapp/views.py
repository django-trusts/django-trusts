from tests.myapp.models import Document
from trusts.decorators import permission_required


@permission_required(Document, 'myapp.change_document')
def edit_document(request, pk):
    return 'ok'
