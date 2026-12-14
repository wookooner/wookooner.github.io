---
title: "PLOAD_IMAGE_NOTIFY_ROUTINE"
ko: "이미지 로드 알림 콜백"
kind: function
summary: "드라이버 이미지나 사용자 이미지(예: DLL 또는 EXE)가 가상 메모리에 매핑될 때 운영 체제가 드라이버에 알리기 위해 호출한다."
defined_in: "각 드라이버가 구현 (프로토타입: ntddk.h)"
decl: driver_impl
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload_image_notify_routine"
---

## 공식 설명

> Called by the operating system to notify the driver when a driver image or a user image (for example, a DLL or EXE) is mapped into virtual memory.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FullImageName` | in, optional | A pointer to a buffered Unicode string that identifies the executable image file. |  |
| `ProcessId` | in | The process ID of the process in which the image has been mapped, but this handle is zero if the newly loaded image is a driver. |  |
| `ImageInfo` | in | A pointer to an IMAGE_INFO structure that contains image information. |  |

## 출처

- Microsoft Learn: [PLOAD_IMAGE_NOTIFY_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload_image_notify_routine)
