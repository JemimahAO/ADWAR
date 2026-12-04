from django.db import models
from django.contrib.auth.models import User
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.conf import settings
from django.core.files.storage import default_storage
from django.core.files.base import ContentFile
import os

# Create your models here.
class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    avatar = models.ImageField(upload_to='avatars/', default='avatars/default-avatar.jpg', blank=True, null=True)
    bio = models.TextField(blank=True)

    def __str__(self):
        return self.user.username

    def save(self, *args, **kwargs):
        # Handle avatar deletion first if needed
        if self.pk:  # If this is an update
            old_profile = Profile.objects.get(pk=self.pk)
            if (old_profile.avatar and self.avatar != old_profile.avatar
                    and old_profile.avatar.name != 'avatars/default-avatar.jpg'):
                old_profile.avatar.delete(save=False)

        # Set default avatar if none exists
        if not self.avatar:
            try:
                default_avatar_path = os.path.join(settings.MEDIA_ROOT, 'avatars', 'default-avatar.jpg')
                if os.path.exists(default_avatar_path):
                    with open(default_avatar_path, 'rb') as f:
                        self.avatar.save('default-avatar.jpg', ContentFile(f.read()), save=False)
            except Exception as e:
                print(f"Error setting default avatar: {e}")
        
        super().save(*args, **kwargs)

# Create user profile when a new user is created
@receiver(post_save, sender=User)
def create_user_profile(sender, instance, created, **kwargs):
    if created:
        profile = Profile.objects.create(user=instance)
        profile.save()

# Save user profile when user is saved
@receiver(post_save, sender=User)
def save_user_profile(sender, instance, **kwargs):
    instance.profile.save()
