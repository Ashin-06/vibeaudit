from django.db import models


class Export(models.Model):
    session_key = models.CharField(max_length=64, blank=True)
    file = models.FileField()
