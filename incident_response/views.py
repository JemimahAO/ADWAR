from django.shortcuts import redirect
from django.contrib.auth.decorators import login_required

@login_required
def incidents(request):
    return redirect('sql_detection:incidents')
