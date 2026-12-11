---
title: "CreateFile"
ko: "파일·장치 열기 (Win32)"
kind: function
aliases: ["CreateFileW"]
summary: "파일·장치를 여는 Win32 함수. 장치를 열면 드라이버에 IRP_MJ_CREATE가 간다."
defined_in: "kernel32.dll / kernelbase.dll · Win32 API"
related: ["[[DeviceIoControl]]", "[[Symbolic link]]", "[[IRP_MJ codes]]", "[[FILE_OBJECT]]", "[[NtCreateFile]]", "[[ZwCreateFile]]"]
status: draft
---

## 어떻게 쓰이나

- 장치 열기: `CreateFileW(L"\\\\.\\MyDevice", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);`
- `\\.\X` → `\??\X` → [[Symbolic link]] → `\Device\X` 순으로 해석된다.
- 커널 쪽 짝: `NtCreateFile` / `ZwCreateFile`, 파일 객체 `_FILE_OBJECT`가 생긴다.

## 헷갈리는 점

- 장치를 열 때 요청한 권한(`GENERIC_READ` 등)과 장치 ACL이 맞아야 연다. IOCTL마다의 권한 비트는 [[CTL_CODE]]의 Access로 다시 검사된다.
