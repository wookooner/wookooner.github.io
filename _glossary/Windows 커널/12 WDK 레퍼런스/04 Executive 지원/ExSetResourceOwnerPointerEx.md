---
title: "ExSetResourceOwnerPointerEx"
ko: "리소스 소유자 포인터 설정(Ex)"
kind: function
summary: "ExSetResourceOwnerPointerEx 루틴은 실행 리소스의 소유권을 호출 스레드에서 리소스 소유자를 식별하는 시스템 주소인 소유자 포인터로 이전한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointerex"
---

## 공식 설명

> The ExSetResourceOwnerPointerEx routine transfers the ownership of an executive resource from the calling thread to an owner pointer, which is a system address that identifies the resource owner.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Resource` | in, out | A pointer to an executive resource (an opaque ERESOURCE structure) that is owned by the calling thread. |  |
| `OwnerPointer` | in | A pointer value that identifies the resource owner. |  |
| `Flags` | in | A set of flags that can modify the operation of this routine. |  |

## 출처

- Microsoft Learn: [ExSetResourceOwnerPointerEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exsetresourceownerpointerex)
