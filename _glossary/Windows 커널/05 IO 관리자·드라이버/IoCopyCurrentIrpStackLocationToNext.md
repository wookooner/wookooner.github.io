---
title: "IoCopyCurrentIrpStackLocationToNext"
ko: "현재 스택 위치를 다음으로 복사"
kind: "function"
aliases: ["IoCopyCurrentIrpStackLocationToNext"]
summary: "현재 I/O 스택 위치 내용을 다음 칸으로 복사한다. 완료 루틴을 걸면서 요청을 아래로 넘길 때 쓴다."
defined_in: "WDM I/O 관리자"
related: ["[[IO_STACK_LOCATION]]", "[[IoSetCompletionRoutine]]", "[[IoSkipCurrentIrpStackLocation]]", "[[IoCallDriver]]"]
status: "draft"
---

## 어떻게 쓰이나

- 완료 루틴이 필요할 때의 정석: `IoCopyCurrentIrpStackLocationToNext(Irp);` → [[IoSetCompletionRoutine]] → [[IoCallDriver]].
- 내 칸 내용을 다음 칸에 복사하므로 아래 드라이버가 같은 인자를 받고, 다음 칸에 완료 콜백을 걸 자리가 생긴다.

## 헷갈리는 점

- 완료 루틴이 **필요 없으면** [[IoSkipCurrentIrpStackLocation]]이 더 싸다(칸 재사용).
- 복사만 할 뿐 완료 루틴은 따로 [[IoSetCompletionRoutine]]으로 설정해야 한다.

## 확인 방법

- [IoCopyCurrentIrpStackLocationToNext (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocopycurrentirpstacklocationtonext)
