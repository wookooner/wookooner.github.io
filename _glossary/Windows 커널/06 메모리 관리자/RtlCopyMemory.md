---
title: "RtlCopyMemory"
ko: "메모리 복사"
kind: function
aliases: ["memcpy", "memmove", "RtlSecureZeroMemory"]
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
