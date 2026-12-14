---
title: "RtlCopyMemoryNonTemporal"
ko: "비임시 이동으로 메모리 복사"
kind: function
summary: "이 함수는 캐시를 오염시키지 않는 non-temporal 이동을 사용해 한 버퍼에서 다른 버퍼로 복사하며, 버퍼가 겹치지 않아야 한다."
defined_in: "wdm.h · NtDll.lib (user mode); NtosKrnl.lib (kernel mode)"
decl: wdm
module: "[[Run-Time Library]]"
related: ["[[RtlCopyMemory]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopymemorynontemporal"
---

## 공식 설명

> This function copies from one buffer to another using non-temporal moves that do not pollute the cache. The buffers shouldn’t overlap.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtDll.lib (user mode); NtosKrnl.lib (kernel mode) |
| 최소 지원 | Available in Windows 2003 and later. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Length` |  |  |  |
| `Source` |  |  |  |
| `Destination` |  |  |  |

## 반환값

None.

## 출처

- Microsoft Learn: [RtlCopyMemoryNonTemporal](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopymemorynontemporal)
