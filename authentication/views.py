from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from .forms import ProfileForm
from .models import Profile

# Login view
def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        user = authenticate(request, username=username, password=password)
        if user is not None:
            login(request, user)
            return redirect('sql_detection:detect')
        else:
            messages.error(request, 'Invalid username or password')
    return render(request, 'authentication/login.html')

# Register view
def register_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        email = request.POST.get('email')
        password1 = request.POST.get('password1')
        password2 = request.POST.get('password2')

        if password1 != password2:
            messages.error(request, 'Passwords do not match')
            return redirect('authentication:register')

        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already exists')
            return redirect('authentication:register')

        if User.objects.filter(email=email).exists():
            messages.error(request, 'Email already exists')
            return redirect('authentication:register')

        user = User.objects.create_user(username=username, email=email, password=password1)
        user.save()
        messages.success(request, 'Account created successfully! Please login.')
        return redirect('authentication:login')
    return render(request, 'authentication/register.html')

# Profile view
@login_required
def profile_view(request):
    # Ensure profile exists
    profile, created = Profile.objects.get_or_create(user=request.user)
    
    edit_mode = request.POST.get('edit_mode')
    
    if request.method == 'POST':
        # Handle edit mode
        if edit_mode == 'true':
            # Get form data with validation
            username = request.POST.get('username', '').strip()
            email = request.POST.get('email', '').strip()
            first_name = request.POST.get('first_name', '').strip()
            last_name = request.POST.get('last_name', '').strip()
            
            # Validate required fields
            if not username:
                messages.error(request, 'Username is required')
                return render(request, 'authentication/profile.html', {
                    'user': request.user,
                    'profile': profile,
                    'edit_mode': True
                })
            
            if not email:
                messages.error(request, 'Email is required')
                return render(request, 'authentication/profile.html', {
                    'user': request.user,
                    'profile': profile,
                    'edit_mode': True
                })
            
            # Validate email format
            if '@' not in email:
                messages.error(request, 'Please enter a valid email address')
                return render(request, 'authentication/profile.html', {
                    'user': request.user,
                    'profile': profile,
                    'edit_mode': True
                })
            
            # Validate username uniqueness
            if username != request.user.username:
                if User.objects.filter(username=username).exists():
                    messages.error(request, 'Username already exists')
                    return render(request, 'authentication/profile.html', {
                        'user': request.user,
                        'profile': profile,
                        'edit_mode': True
                    })
            
            # Handle avatar upload if provided
            avatar = request.FILES.get('avatar')
            if avatar:
                try:
                    # Local filesystem storage needs the directory; object storage does not
                    try:
                        avatar_dir = os.path.join(settings.MEDIA_ROOT, 'avatars')
                        os.makedirs(avatar_dir, exist_ok=True)
                    except OSError:
                        pass
                    
                    # Generate a unique filename using timestamp
                    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
                    filename = f'{request.user.username}_{timestamp}_{avatar.name}'
                    avatar_path = os.path.join('avatars', filename)
                    
                    # Delete old avatar if it exists (keep the shared default)
                    if profile.avatar and profile.avatar.name != 'avatars/default-avatar.jpg':
                        try:
                            profile.avatar.delete(save=False)
                        except Exception as e:
                            logging.error(f"Error deleting old avatar: {str(e)}")
                    
                    # Save new avatar
                    profile.avatar.save(filename, avatar, save=False)
                    profile.save()
                    
                    messages.success(request, 'Profile picture updated successfully!')
                except Exception as e:
                    logging.error(f"Error updating profile picture: {str(e)}", exc_info=True)
                    messages.error(request, 'Error updating profile picture. Please try again.')
                    return render(request, 'authentication/profile.html', {
                        'user': request.user,
                        'profile': profile,
                        'edit_mode': True
                    })
            
            # Update user fields
            request.user.username = username
            request.user.email = email
            request.user.first_name = first_name
            request.user.last_name = last_name
            request.user.save()
            
            messages.success(request, 'Profile updated successfully!')
            return redirect('authentication:profile')
        else:
            # Handle cancel action
            return redirect('authentication:profile')
    
    return render(request, 'authentication/profile.html', {
        'user': request.user,
        'profile': profile,
        'edit_mode': edit_mode
    })

# Logout view
def logout_view(request):
    logout(request)
    return redirect('authentication:login')
