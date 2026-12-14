---
title: "IoCreateSystemThread"
ko: "시스템 스레드 생성"
kind: function
summary: "IoCreateSystemThread 루틴은 커널 모드에서 실행되는 시스템 스레드를 만들고 해당 스레드의 핸들을 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[DEVICE_OBJECT]]", "[[DRIVER_OBJECT]]", "[[PsCreateSystemThread]]", "[[PsTerminateSystemThread]]", "[[KSTART_ROUTINE]]", "[[ZwClose]]", "[[ACCESS_MASK]]", "[[OBJECT_ATTRIBUTES]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesystemthread"
---

## 공식 설명

> The IoCreateSystemThread routine creates a system thread that executes in kernel mode, and supplies a handle for the thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `IoObject` | in, out | A pointer to the DEVICE_OBJECT or DRIVER_OBJECT to associate with the created thread. | [[DEVICE_OBJECT]], [[DRIVER_OBJECT]] |
| `ThreadHandle` | out | A pointer to a variable to which the routine writes the kernel handle for the created thread. | [[ZwClose]] |
| `DesiredAccess` | in | The ACCESS_MASK value that represents the types of access the caller requests to the created thread. | [[ACCESS_MASK]] |
| `ObjectAttributes` | in, optional | A pointer to an OBJECT_ATTRIBUTES structure that specifies the thread object's attributes. | [[OBJECT_ATTRIBUTES]] |
| `ProcessHandle` | in, optional | An open handle for the process in whose address space the created thread is to run. |  |
| `ClientId` | out, optional | A pointer to a structure to which the routine writes the client identifier for the created thread. |  |
| `StartRoutine` | in | A pointer to a ThreadStart routine that is the entry point for the created thread. | [[KSTART_ROUTINE]] |
| `StartContext` | in, optional | A context pointer that is passed as the *StartContext* parameter to the ThreadStart routine when the created thread starts to run. | [[KSTART_ROUTINE]] |

## 반환값

IoCreateSystemThread returns STATUS_SUCCESS if the new thread was successfully created.

## 출처

- Microsoft Learn: [IoCreateSystemThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocreatesystemthread)
