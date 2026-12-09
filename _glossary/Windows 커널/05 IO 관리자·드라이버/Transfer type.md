---
title: "버퍼 전달 방식 (METHOD_*)"
ko: "Transfer type"
kind: constant
aliases: ["Transfer type", "METHOD_BUFFERED", "METHOD_IN_DIRECT", "METHOD_OUT_DIRECT", "METHOD_NEITHER", "Buffered I/O", "Direct I/O", "Neither I/O"]
summary: "IOCTL 버퍼를 I/O Manager가 드라이버에 어떻게 넘길지 정하는 값. IOCTL 코드 하위 2비트."
defined_in: "WDK 헤더 (devioctl.h)"
related: ["[[IOCTL]]", "[[CTL_CODE]]", "[[SystemBuffer]]", "[[Type3InputBuffer]]", "[[MDL]]"]
status: draft
---

## 네 가지 방식

| 값 | 이름 | 입력 버퍼 | 출력 버퍼 |
|---|---|---|---|
| 0 | `METHOD_BUFFERED` | [[SystemBuffer]]로 복사됨 | 같은 `SystemBuffer`에 써서 돌려줌 |
| 1 | `METHOD_IN_DIRECT` | `SystemBuffer`로 복사 | [[MDL]]로 잠금(`Irp->MdlAddress`) |
| 2 | `METHOD_OUT_DIRECT` | `SystemBuffer`로 복사 | MDL로 잠금 |
| 3 | `METHOD_NEITHER` | 사용자 주소 그대로 ([[Type3InputBuffer]]) | 사용자 주소 그대로 (`Irp->UserBuffer`) |

## 헷갈리는 점

- `METHOD_BUFFERED`가 가장 안전하지만, **입력·출력이 같은 버퍼를 공유**한다. 길이는 `max(입력, 출력)`. 출력을 쓰기 전에 입력을 다 읽어 둬야 한다.
- `METHOD_BUFFERED`라도 출력 길이만큼 다 채우지 않고 `IoStatus.Information`을 크게 돌려주면 [[Uninitialized memory|커널 메모리 누출]]이 된다.
- `METHOD_NEITHER`는 드라이버가 직접 [[ProbeForRead]] + [[SEH|__try]]로 검사하고 복사해야 한다. 빠뜨리면 [[Arbitrary read-write|Arbitrary read/write]].
- 이름이 IN/OUT이어도 DIRECT 방식의 MDL 버퍼는 방향 검사(읽기/쓰기)가 방식에 따라 다르다. 공식 문서로 확인.
