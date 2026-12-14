---
title: "FILE_OBJECT"
ko: "커널 파일 객체"
kind: "struct"
aliases: ["_FILE_OBJECT"]
summary: "열린 파일 또는 장치에 대한 I/O 상태를 표현하는 커널 객체의 구조체다."
defined_in: "Windows I/O 객체"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

같은 파일을 두 번 열면 같은 파일을 대상으로 하더라도 서로 다른 파일 객체가 생길 수 있다. 반대로 열린 핸들을 복제하면 두 핸들이 같은 파일 객체를 참조할 수 있다. 파일 이름, 핸들 값, 파일 객체의 주소를 구분해서 읽는다.

## 헷갈리는 점

CreateFile은 열기를 요청하는 함수이며 FILE_OBJECT는 그 함수의 별칭이 아니다.

## 확인 방법

수집 문헌 016번(「Investigating Filter Communication Ports」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).

## 공식 레퍼런스 (Microsoft Learn)

> The FILE_OBJECT structure is used by the system to represent a file object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[FILE_OBJECT.Type|Type]] — 객체 유형
- [[FILE_OBJECT.Size|Size]] — 파일 객체 크기
- [[FILE_OBJECT.DeviceObject|DeviceObject]] — 대상 장치 객체
- [[FILE_OBJECT.Vpb|Vpb]] — 볼륨 매개변수 블록
- [[FsContext|FsContext]]
- [[FsContext|FsContext2]]
- [[FILE_OBJECT.SectionObjectPointer|SectionObjectPointer]] — 섹션 객체 포인터
- [[FILE_OBJECT.PrivateCacheMap|PrivateCacheMap]] — 프라이빗 캐시 맵
- [[FILE_OBJECT.FinalStatus|FinalStatus]] — 최종 상태
- [[FILE_OBJECT.RelatedFileObject|RelatedFileObject]] — 관련 파일 객체
- [[FILE_OBJECT.LockOperation|LockOperation]] — 잠금 작업
- [[FILE_OBJECT.DeletePending|DeletePending]] — 삭제 대기
- [[FILE_OBJECT.ReadAccess|ReadAccess]] — 읽기 액세스
- [[FILE_OBJECT.WriteAccess|WriteAccess]] — 쓰기 액세스
- [[FILE_OBJECT.DeleteAccess|DeleteAccess]] — 삭제 액세스
- [[FILE_OBJECT.SharedRead|SharedRead]] — 읽기 공유
- [[FILE_OBJECT.SharedWrite|SharedWrite]] — 쓰기 공유
- [[FILE_OBJECT.SharedDelete|SharedDelete]] — 삭제 공유
- [[FILE_OBJECT.Flags|Flags]] — 파일 객체 플래그
- [[FILE_OBJECT.FileName|FileName]] — 파일 이름
- [[FILE_OBJECT.CurrentByteOffset|CurrentByteOffset]] — 현재 바이트 오프셋
- [[FILE_OBJECT.Waiters|Waiters]] — 대기자 수
- [[FILE_OBJECT.Busy|Busy]] — 사용 중 여부
- [[FILE_OBJECT.LastLock|LastLock]] — 마지막 잠금
- [[FILE_OBJECT.Lock|Lock]] — 파일 객체 이벤트 잠금
- [[FILE_OBJECT.Event|Event]] — 파일 객체 이벤트
- [[FILE_OBJECT.CompletionContext|CompletionContext]] — 완료 컨텍스트
- [[FILE_OBJECT.IrpListLock|IrpListLock]] — IRP 리스트 스핀 락
- [[FILE_OBJECT.IrpList|IrpList]] — IRP 리스트
- [[FILE_OBJECT.FileObjectExtension|FileObjectExtension]] — 파일 객체 확장
- [[FILE_OBJECT._IOP_FILE_OBJECT_EXTENSION|_IOP_FILE_OBJECT_EXTENSION]] — 파일 객체 확장 구조체

### 출처

- Microsoft Learn: [FILE_OBJECT](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_file_object)
