import ctypes

kernel32 = ctypes.windll.kernel32
for d in ['C:/', 'D:/']:
    free = ctypes.c_ulonglong(0)
    total = ctypes.c_ulonglong(0)
    kernel32.GetDiskFreeSpaceExW(d, None, ctypes.byref(total), ctypes.byref(free))
    total_gb = total.value / (1024**3)
    free_gb = free.value / (1024**3)
    used_gb = total_gb - free_gb
    pct = (used_gb / total_gb) * 100
    print(f"{d:<5} {total_gb:.0f} GB total  {used_gb:.0f} GB used  {free_gb:.0f} GB free  ({pct:.0f}% used)")
