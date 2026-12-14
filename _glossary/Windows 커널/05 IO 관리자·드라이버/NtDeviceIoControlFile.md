---
title: "NtDeviceIoControlFile"
ko: "장치 제어 시스템 콜"
kind: function
aliases: ["ZwDeviceIoControlFile"]
summary: "사용자 모드 DeviceIoControl이 커널에서 도달하는 시스템 콜. IOCTL 요청을 IRP로 만들어 대상 드라이버에 보낸다."
defined_in: "ntoskrnl.exe · 시스템 서비스"
related: ["[[DeviceIoControl]]", "[[IRP_MJ_DEVICE_CONTROL]]", "[[IOCTL]]", "[[IRP]]", "[[Transfer type]]"]
status: draft
decl: ntifs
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

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about the NtDeviceIoControlFile function.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | PASSIVE_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FileHandle` | in | Handle returned by ZwCreateFile or ZwOpenFile for the file object representing the device to which the control information should be given or from which information should be returned. | [[NtCreateFile]], [[NtOpenFile]], [[ZwCreateFile]], [[NtOpenFile]] |
| `Event` | in, optional | Handle for a caller-created event. |  |
| `ApcRoutine` | in, optional | Address of an optional, caller-supplied APC routine to be called when the requested operation completes. |  |
| `ApcContext` | in, optional | Pointer to a caller-determined context area. |  |
| `IoStatusBlock` | out | Pointer to a variable that receives the final completion status and information about the operation. |  |
| `IoControlCode` | in | IOCTL_*Xxx* code that indicates which device I/O control operation is to be carried out on, usually by the underlying device driver. |  |
| `InputBuffer` | in, optional | Pointer to a caller-allocated input buffer that contains device-specific information to be given to the target device. | [[IO_STACK_LOCATION]] |
| `InputBufferLength` | in | Size, in bytes, of the buffer at InputBuffer. | [[IO_STACK_LOCATION]] |
| `OutputBuffer` | out, optional | Pointer to a caller-allocated output buffer in which information is returned from the target device. | [[IO_STACK_LOCATION]] |
| `OutputBufferLength` | in | Size, in bytes, of the buffer at OutputBuffer. | [[IO_STACK_LOCATION]] |

### 반환값

ZwDeviceIoControlFile returns STATUS_SUCCESS if the underlying driver(s) successfully carried out the requested operation.

### 출처

- Microsoft Learn: [NtDeviceIoControlFile](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntdeviceiocontrolfile)
