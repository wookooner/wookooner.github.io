---
title: "PsCreateSystemThread"
ko: "시스템 스레드 생성"
kind: function
summary: "커널 모드에서 실행되는 시스템 스레드를 만들고 그 스레드의 핸들을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Process Manager]]"
related: ["[[KeSetBasePriorityThread]]", "[[KeSetPriorityThread]]", "[[PsTerminateSystemThread]]", "[[KSTART_ROUTINE]]", "[[ZwSetInformationThread]]", "[[ZwClose]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread"
---

## 공식 설명

> The PsCreateSystemThread routine creates a system thread that executes in kernel mode and returns a handle for the thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ThreadHandle` | out | Points to a variable that will receive the handle. | [[ZwClose]] |
| `DesiredAccess` | in | Specifies the ACCESS_MASK value that represents the requested types of access to the created thread. |  |
| `ObjectAttributes` | in, optional | Points to a structure that specifies the object's attributes. |  |
| `ProcessHandle` | in, optional | Specifies an open handle for the process in whose address space the thread is to be run. |  |
| `ClientId` | out, optional | Points to a structure that receives the client identifier of the new thread. |  |
| `StartRoutine` | in | The entry point for the newly created system thread. | [[KSTART_ROUTINE]] |
| `StartContext` | in, optional | Supplies a single argument that is passed to the thread when it begins execution. |  |

## 반환값

PsCreateSystemThread returns STATUS_SUCCESS if the thread was created.

## 출처

- Microsoft Learn: [PsCreateSystemThread](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-pscreatesystemthread)
