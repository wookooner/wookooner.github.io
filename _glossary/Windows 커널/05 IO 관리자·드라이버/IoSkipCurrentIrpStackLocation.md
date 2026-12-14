---
title: "IoSkipCurrentIrpStackLocation"
ko: "현재 스택 위치 건너뛰기"
kind: "function"
aliases: ["IoSkipCurrentIrpStackLocation"]
summary: "현재 I/O 스택 위치를 그대로 재사용해 아래 드라이버로 통과시킨다(완료 루틴 없이)."
defined_in: "WDM I/O 관리자"
related: ["[[IO_STACK_LOCATION]]", "[[IoCallDriver]]", "[[IoCopyCurrentIrpStackLocationToNext]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

- 필터 드라이버가 요청을 손대지 않고 아래로 그냥 넘길 때 쓴다.
- `CurrentLocation`을 되돌려, `IoCallDriver` 뒤에도 같은 칸을 아래 드라이버가 보게 한다(스택 칸 하나 절약).

## 헷갈리는 점

- 이걸 쓰면 **완료 루틴을 걸 수 없다**(다음 칸을 안 쓰기 때문). 완료 루틴이 필요하면 [[IoCopyCurrentIrpStackLocationToNext]].
- Skip 후 완료 루틴을 설정하면 다른 드라이버의 칸을 망가뜨린다(스택 손상).

## 확인 방법

- [IoSkipCurrentIrpStackLocation (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioskipcurrentirpstacklocation)

## 공식 레퍼런스 (Microsoft Learn)

> Learn more about: IoSkipCurrentIrpStackLocation

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 최소 지원 | Windows 2000 |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | A pointer to the IRP. |  |

### 출처

- Microsoft Learn: [IoSkipCurrentIrpStackLocation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioskipcurrentirpstacklocation)
