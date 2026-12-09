---
title: "DeviceIoControl"
ko: "장치 제어 요청 보내기 (Win32)"
kind: function
aliases: ["NtDeviceIoControlFile"]
summary: "사용자 모드에서 드라이버에 IOCTL을 보내는 Win32 함수. 커널에선 IRP_MJ_DEVICE_CONTROL로 도착한다."
defined_in: "kernel32.dll / kernelbase.dll · Win32 API"
related: ["[[IOCTL]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[CreateFile]]"]
status: draft
---

## 어떻게 쓰이나

- `DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer, nInBufferSize, lpOutBuffer, nOutBufferSize, &bytesReturned, NULL);`
- `hDevice`는 [[CreateFile]]로 연 장치 핸들.
- 내부 경로: kernelbase → `NtDeviceIoControlFile`(ntdll) → [[System call]] → [[IO Manager]] → [[IRP]] → 드라이버.

## 헷갈리는 점

- 입력·출력 길이와 버퍼 주소는 전부 호출자가 정한다. 드라이버 입장에선 신뢰할 수 없는 값.
- `NtFsControlFile`(FSCTL)은 파일 시스템용 비슷한 경로다.
