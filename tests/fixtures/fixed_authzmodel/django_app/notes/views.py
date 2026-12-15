from django.contrib.auth.decorators import login_required, permission_required
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404

from .models import Folder, Note


@login_required
def note_detail(request, pk):
    note = get_object_or_404(Note, pk=pk, user=request.user)
    return JsonResponse({"body": note.body})


@login_required
def note_update(request, pk):
    note = Note.objects.get(pk=pk, user=request.user)
    note.body = request.POST["body"]
    note.save()
    return JsonResponse({"ok": True})


@login_required
def move_note(request, folder_id, note_id):
    folder = get_object_or_404(Folder, pk=folder_id)
    if folder.owner != request.user:
        return HttpResponseForbidden()
    Note.objects.filter(pk=note_id, user=request.user).update(folder=folder)
    return JsonResponse({"ok": True})


@permission_required("notes.change_folder")
def rename_folder(request, folder_id):
    Folder.objects.filter(pk=folder_id).update(name=request.POST["name"])
    return JsonResponse({"ok": True})


@permission_required("notes.change_folder")
def lock_folder(request, folder_id):
    Folder.objects.filter(pk=folder_id).update(locked=True)
    return JsonResponse({"ok": True})


@permission_required("notes.delete_folder")
def delete_folder(request, folder_id):
    Folder.objects.filter(pk=folder_id).delete()
    return JsonResponse({"ok": True})
