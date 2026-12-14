---
# 커널 맵 탭. 뷰어 본체는 /kernel-map/view/ (kernel-map.html), 데이터는 _glossary/ + _data/kernel_map.yml.
title: 커널 맵
icon: fas fa-project-diagram
order: 6
---

용어집 노트를 **유저 모드 / 커널 모드 그래프**와 **커널 가상 주소 공간 메모리 맵**으로 보는 뷰어입니다.

<p><a class="btn btn-primary" href="{{ '/kernel-map/view/' | relative_url }}">커널 맵 열기 →</a></p>

- 모듈·드라이버·커널 구성요소는 버블, 함수·구조체·타입·상수는 **선언된 곳**(wdm.h · ntifs.h · Win32 API · Native API · 비공개 내부 …)별 상자에 모여 소속 구성요소 옆에 놓입니다. 범례에서 WDK 공개 / SDK / 비공개 같은 출처별로 켜고 끌 수 있습니다.
- 검색창에 함수·구조체·드라이버 이름을 넣으면 그 노드와 이웃이 펼쳐지고, 정의·본문·연결이 오른쪽에 뜹니다.
- 노드에 마우스를 올리면 직접 연결된 노드와 관계 라벨만 강조되고, 그 데이터가 놓이는 메모리 영역이 빛납니다.
- 메모리 블록을 누르면 그 메모리를 쓰는 노드만 강조됩니다.
- 시나리오: `DeviceIoControl → afd.sys`, `RegOpenKeyExW → 하이브 셀`, 드라이버 로드, 인터럽트 → DPC를 단계별로 재생합니다.

## 내용 추가하기

- 새 용어: `_glossary/`에 노트를 만들면 다음 빌드에서 그래프에 자동으로 들어갑니다. 위치는 이름 접두사·폴더·`defined_in`으로 자동 분류됩니다.
- 위치를 직접 정하려면 노트 frontmatter에 적습니다.

```yaml
ring: kernel                 # user | kernel
module: "[[afd.sys]]"        # 이 노드가 모일 모듈·구성요소
memory: [nonpaged]           # user | nonpaged | paged | registry | ptes | session | images
edges: ["호출 [[AfdDispatch]]", "할당 [[IRP]]"]   # 라벨 + 대상, 화살표 방향은 이 노트 → 대상
decl: wdm                    # 선언된 곳(상자). 보통은 defined_in에 헤더 이름을 적으면 자동
```

- 흐름 화살표·메모리 슬롯·시나리오는 `_data/kernel_map.yml`에서 고칩니다.
- 뷰어 안의 `＋ 노드·연결 추가`는 브라우저에만 저장됩니다. 노드 상세의 **노트로 복사**로 노트 형식을 받아 `_glossary/`에 넣으면 영구 반영됩니다.
