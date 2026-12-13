---
title: "IoCompleteRequest"
ko: "IRP 완료"
kind: function
aliases: ["IO_NO_INCREMENT", "IofCompleteRequest"]
summary: "드라이버가 IRP 처리를 끝냈다고 I/O Manager에게 알리는 함수. 결과는 Irp->IoStatus에 미리 채운다."
defined_in: "ntoskrnl.exe · 익스포트 (wdm.h)"
related: ["[[IRP]]", "[[IO_STATUS_BLOCK]]", "[[NTSTATUS]]"]
status: draft
---

## 어떻게 쓰이나

- `Irp->IoStatus.Status = status; Irp->IoStatus.Information = 바이트수; IoCompleteRequest(Irp, IO_NO_INCREMENT); return status;`
- I/O Manager가 결과를 사용자에게 복사하고 IRP를 정리한다.

## 헷갈리는 점

- 완료한 IRP는 다시 만지면 안 된다. 완료 후 `Irp->IoStatus.Status`를 읽어 반환하는 실수 → [[Use-after-free]]. 상태를 지역 변수에 먼저 저장.
- 같은 IRP를 두 번 완료하면 `MULTIPLE_IRP_COMPLETE_REQUESTS`(0x44) BSOD.
