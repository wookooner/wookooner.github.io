---
title: "IoCopyCurrentIrpStackLocationToNext"
ko: "현재 스택 위치를 다음으로 복사"
kind: "function"
aliases: ["IoCopyCurrentIrpStackLocationToNext"]
summary: "현재 I/O 스택 위치 내용을 다음 칸으로 복사한다. 완료 루틴을 걸면서 요청을 아래로 넘길 때 쓴다."
defined_in: "WDM I/O 관리자"
related: ["[[IO_STACK_LOCATION]]", "[[IoSetCompletionRoutine]]", "[[IoSkipCurrentIrpStackLocation]]", "[[IoCallDriver]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

- 완료 루틴이 필요할 때의 정석: `IoCopyCurrentIrpStackLocationToNext(Irp);` → [[IoSetCompletionRoutine]] → [[IoCallDriver]].
- 내 칸 내용을 다음 칸에 복사하므로 아래 드라이버가 같은 인자를 받고, 다음 칸에 완료 콜백을 걸 자리가 생긴다.

## 헷갈리는 점

- 완료 루틴이 **필요 없으면** [[IoSkipCurrentIrpStackLocation]]이 더 싸다(칸 재사용).
- 복사만 할 뿐 완료 루틴은 따로 [[IoSetCompletionRoutine]]으로 설정해야 한다.

## 확인 방법

- [IoCopyCurrentIrpStackLocationToNext (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocopycurrentirpstacklocationtonext)

## 공식 레퍼런스 (Microsoft Learn)

> The IoCopyCurrentIrpStackLocationToNext routine copies the IRP stack parameters from the current I/O stack location to the stack location of the next-lower driver.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | A pointer to the IRP. |  |

### 출처

- Microsoft Learn: [IoCopyCurrentIrpStackLocationToNext](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocopycurrentirpstacklocationtonext)
