from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404
from django.utils.functional import cached_property
from django.views import View

from .records import Export


class DownloadView(View):
    @cached_property
    def object(self):
        export = get_object_or_404(Export, id=self.kwargs["id"])  # expect: AUTH027
        if export.session_key:
            if export.session_key != self.request.session.session_key:
                raise Http404()
        return export

    def get(self, request, *args, **kwargs):
        return FileResponse(self.object.file.open())
