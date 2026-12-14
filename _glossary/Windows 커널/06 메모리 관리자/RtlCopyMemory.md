---
title: "RtlCopyMemory"
ko: "메모리 복사"
kind: function
aliases: ["memcpy", "memmove"]
summary: "메모리 블록을 복사하는 커널 함수(매크로, memcpy와 같다). 겹치는 영역은 RtlMoveMemory를 쓴다."
defined_in: "WDK 헤더 (wdm.h) · 매크로"
related: ["[[ProbeForRead]]", "[[Pool overflow]]", "[[SystemBuffer]]", "[[RtlMoveMemory]]", "[[RtlZeroMemory]]"]
status: draft
---

## 어떻게 쓰이나

- `RtlCopyMemory(Destination, Source, Length);`
- 겹치는 영역: `RtlMoveMemory`(memmove), 0으로 채우기: `RtlZeroMemory`, 비교: `RtlCompareMemory`.
- 사용자 버퍼를 커널로 복사할 때 쓴다(METHOD_NEITHER에서는 [[ProbeForRead]] + [[SEH|__try]] 안에서).

## 헷갈리는 점

- **Length를 누가 정하는지**가 핵심. 사용자 입력 길이를 그대로 넣고 목적지 크기를 확인하지 않으면 [[Pool overflow]].
- 복사 자체는 검증을 하지 않는다. 잘못된 커널 주소면 BSOD.

## 공식 레퍼런스 (Microsoft Learn)

> Learn how the RtlCopyMemory routine copies the contents of a source memory block to a destination memory block.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtDll.dll (user mode); NtosKrnl.exe (kernel mode) |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Destination` | out | A pointer to the destination memory block to copy the bytes to. |  |
| `Source` | in | A pointer to the source memory block to copy the bytes from. |  |
| `Length` | in | The number of bytes to copy from the source to the destination. |  |

### 출처

- Microsoft Learn: [RtlCopyMemory](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlcopymemory)
