---
title: "IoGetDeviceObjectPointer"
ko: "장치 객체 포인터 조회"
kind: function
summary: "IoGetDeviceObjectPointer 루틴은 요청한 객체 접근을 허용할 수 있으면 이름이 지정된 장치 객체의 스택 최상위 객체에 대한 포인터와 해당 파일 객체에 대한 포인터를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceobjectpointer"
---

## 공식 설명

> The IoGetDeviceObjectPointer routine returns a pointer to the top object in the named device object's stack and a pointer to the corresponding file object, if the requested access to the objects can be granted.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ObjectName` | in | Pointer to a buffer that contains a Unicode string that is the name of the device object. |  |
| `DesiredAccess` | in | Specifies the ACCESS_MASK value that represents the desired access. |  |
| `FileObject` | out | Pointer to the file object that represents the corresponding device object to user-mode code if the call is successful. |  |
| `DeviceObject` | out | Pointer to the device object that represents the named logical, virtual, or physical device if the call is successful. |  |

## 반환값

IoGetDeviceObjectPointer returns STATUS_SUCCESS if it is successful.

## 출처

- Microsoft Learn: [IoGetDeviceObjectPointer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceobjectpointer)
