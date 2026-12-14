---
title: "RtlPrefetchMemoryNonTemporal"
ko: "비임시 메모리 프리페치 힌트"
kind: function
summary: "RtlPrefetchMemoryNonTemporal 루틴은 버퍼를 프로세서 캐시로 일시적으로 옮겨야 한다는 힌트를 프로세서에 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Run-Time Library]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlprefetchmemorynontemporal"
---

## 공식 설명

> The RtlPrefetchMemoryNonTemporal routine provides a hint to the processor that a buffer should be temporarily moved into the processor cache.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Source` | in | A pointer to the buffer to be moved into the processor cache. |  |
| `Length` | in | The length of the buffer to be moved. |  |

## 반환값

None.

## 출처

- Microsoft Learn: [RtlPrefetchMemoryNonTemporal](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlprefetchmemorynontemporal)
