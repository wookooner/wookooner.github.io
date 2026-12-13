---
title: "NtDeviceIoControlFile"
ko: "장치 제어 시스템 콜"
kind: function
aliases: ["ZwDeviceIoControlFile"]
summary: "사용자 모드 DeviceIoControl이 커널에서 도달하는 시스템 콜. IOCTL 요청을 IRP로 만들어 대상 드라이버에 보낸다."
defined_in: "ntoskrnl.exe · 시스템 서비스"
related: ["[[DeviceIoControl]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[IOCTL]]", "[[IRP]]", "[[Transfer type]]"]
status: draft
---

## 어떻게 쓰이나

- `DeviceIoControl`(kernel32)이 `ntdll`을 거쳐 이 시스템 콜로 들어온다.
- 핸들을 [[FILE_OBJECT]]로 바꾸고, IRP를 할당해 `MajorFunction`에 `IRP_MJ_DEVICE_CONTROL`(0x0E)을, 스택 위치에 IOCTL 코드와 입출력 길이를 채운다.
- IOCTL 코드의 [[Transfer type|전달 방식]]에 따라 버퍼를 준비한 뒤 `IoCallDriver`로 드라이버에 넘긴다.

## 헷갈리는 점

- `NtFsControlFile`(FSCTL)과 짝을 이루지만 다른 시스템 콜이다. 한쪽은 장치 제어, 한쪽은 파일 시스템 제어다.
- 읽기/쓰기 전용 경로(`NtReadFile`/`NtWriteFile`)와 달리, 이 경로는 임의의 기능 코드를 드라이버에 전달한다.

## 확인 방법

- `DeviceIoControl` 호출을 WinDbg에서 `bp nt!NtDeviceIoControlFile`으로 잡아 인자를 본다.
