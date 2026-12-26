# HTTP CSIC 2010

Bản CSV đi kèm có 61.065 yêu cầu với 36.000 nhãn bình thường và 25.065 nhãn bất thường. Đây là bộ kiểm thử được sinh tự động cho ứng dụng thương mại điện tử. Nhãn bất thường có phạm vi rộng hơn bộ 105 chữ ký và không có trường nhóm tấn công tương thích.

E11 đọc các trường `Method`, `URL`, `content` và `classification` bằng `src/csic_loader.py`. Các trường văn bản được ghép thành một dòng cho mỗi yêu cầu, sau đó so sánh hai chế độ chuẩn hóa. Từ thư mục ma-nguon, dùng `python reproduce.py --only E11` để chạy riêng. Số đếm tổng quát có thể kiểm tra bằng `python tests/test_pipeline.py`.

Nguồn mô tả dữ liệu là C. Torrano Giménez, A. Pérez Villegas và G. Álvarez Marañón, [HTTP Dataset CSIC 2010](https://petescully.co.uk/wp-content/uploads/2018/04/http_dataset_csic_2010.pdf), CSIC, 2010. Tệp CSV được giữ nguyên từ bộ tài liệu đính kèm của đề tài.
