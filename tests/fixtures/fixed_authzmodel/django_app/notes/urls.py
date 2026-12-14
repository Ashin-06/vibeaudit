from django.urls import path

from . import views

urlpatterns = [
    path("notes/<int:pk>/", views.note_detail),
    path("notes/<int:pk>/edit/", views.note_update),
    path("folders/<int:folder_id>/notes/<int:note_id>/move/", views.move_note),
    path("folders/<int:folder_id>/rename/", views.rename_folder),
    path("folders/<int:folder_id>/lock/", views.lock_folder),
    path("folders/<int:folder_id>/delete/", views.delete_folder),
]
