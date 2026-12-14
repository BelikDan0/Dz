"""Flask web application for industrial pollution and emissions monitoring."""

from __future__ import annotations

import os
from datetime import datetime
from functools import wraps
from typing import Any, Callable

from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload, sessionmaker

from models import (
    AuditLog,
    Emission,
    Source,
    User,
    compute_sha256,
    create_db_engine,
    ensure_database_ready,
    write_audit,
)


def create_app(db_path: str | None = None) -> Flask:
    """Application factory creating configured Flask app and SQLite database."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get(
        "FLASK_SECRET_KEY", "pollution-monitoring-dev-secret-key"
    )
    resolved_db = db_path or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "MyDataBase.db"
    )
    app.config["DATABASE_PATH"] = resolved_db

    engine = create_db_engine(resolved_db)
    session_factory: sessionmaker[Session] = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )
    ensure_database_ready(engine, session_factory)

    app.extensions["db_engine"] = engine
    app.extensions["db_session_factory"] = session_factory

    def get_db() -> Session:
        if "db" not in g:
            g.db = session_factory()
        return g.db

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def get_current_user() -> User | None:
        user_id = session.get("user_id")
        if not user_id:
            return None
        db = get_db()
        user = db.get(User, user_id)
        if user is None:
            session.pop("user_id", None)
        return user

    def _is_api_request() -> bool:
        return request.path.startswith("/api/")

    def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = get_current_user()
            if user is None:
                if _is_api_request():
                    return jsonify({"error": "Требуется авторизация."}), 401
                return redirect(url_for("login"))
            g.current_user = user
            return fn(*args, **kwargs)

        return wrapper

    def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        @login_required
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if g.current_user.Role != "Admin":
                if _is_api_request():
                    return (
                        jsonify(
                            {"error": "Доступ запрещён. Требуются права администратора."}
                        ),
                        403,
                    )
                return redirect(url_for("index"))
            return fn(*args, **kwargs)

        return wrapper

    # ------------------------------------------------------------------
    # Authentication & HTML Pages
    # ------------------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        if request.method == "GET":
            return render_template("login.html", error=None, username="")

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        db = get_db()
        user = db.scalar(
            select(User).where(
                User.Username == username,
                User.PasswordHash == compute_sha256(password),
            )
        )
        if user is None:
            return (
                render_template(
                    "login.html",
                    error="Неверный логин или пароль.",
                    username=username,
                ),
                401,
            )

        session["user_id"] = user.ID_User
        write_audit(
            db,
            user.Username,
            "Вход в систему",
            "Users",
            f"Выполнен вход с ролью {user.Role}",
        )
        return redirect(url_for("index"))

    @app.post("/api/login")
    def api_login() -> Any:
        data = request.get_json(silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        db = get_db()
        user = db.scalar(
            select(User).where(
                User.Username == username,
                User.PasswordHash == compute_sha256(password),
            )
        )
        if user is None:
            return jsonify({"error": "Неверный логин или пароль."}), 401

        session["user_id"] = user.ID_User
        write_audit(
            db,
            user.Username,
            "Вход в систему",
            "Users",
            f"Выполнен вход с ролью {user.Role}",
        )
        return jsonify({"user": user.to_dict()})

    @app.route("/logout", methods=["GET", "POST"])
    def logout() -> Any:
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index() -> Any:
        db = get_db()
        sources = db.scalars(select(Source).order_by(Source.ID_Source)).all()
        first_source_id = sources[0].ID_Source if sources else None

        emissions_stmt = (
            select(Emission)
            .options(joinedload(Emission.source))
            .order_by(Emission.ID_Emission)
        )
        if first_source_id is not None:
            emissions_stmt = emissions_stmt.where(Emission.ID_Source == first_source_id)
        emissions = db.scalars(emissions_stmt).all()

        return render_template(
            "index.html",
            current_user=g.current_user,
            sources=[s.to_dict() for s in sources],
            emissions=[e.to_dict() for e in emissions],
            selected_source_id=first_source_id,
            today_iso=datetime.now().strftime("%Y-%m-%d"),
        )

    @app.get("/admin")
    @admin_required
    def admin_panel() -> Any:
        db = get_db()
        users = db.scalars(select(User).order_by(User.ID_User)).all()
        logs = db.scalars(
            select(AuditLog).order_by(AuditLog.Timestamp.desc(), AuditLog.ID_Log.desc())
        ).all()
        usernames = db.scalars(
            select(AuditLog.Username).distinct().order_by(AuditLog.Username)
        ).all()
        return render_template(
            "admin.html",
            current_user=g.current_user,
            users=[u.to_dict() for u in users],
            logs=[entry.to_dict() for entry in logs],
            usernames=list(usernames),
        )

    # ------------------------------------------------------------------
    # Sources CRUD API
    # ------------------------------------------------------------------

    @app.get("/api/sources")
    @login_required
    def list_sources() -> Any:
        db = get_db()
        sources = db.scalars(select(Source).order_by(Source.ID_Source)).all()
        return jsonify({"sources": [s.to_dict() for s in sources]})

    @app.post("/api/sources")
    @admin_required
    def create_source() -> Any:
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        address = (data.get("address") or "").strip()
        if not name:
            return jsonify({"error": "Укажите название источника выбросов."}), 400

        db = get_db()
        source = Source(Name=name, Address=address)
        db.add(source)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Добавление",
            "Sources",
            f"Добавлен источник «{source.Name}» ({source.Address})",
        )
        return jsonify({"source": source.to_dict()}), 201

    @app.put("/api/sources/<int:source_id>")
    @admin_required
    def update_source(source_id: int) -> Any:
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        address = (data.get("address") or "").strip()
        if not name:
            return jsonify({"error": "Укажите название источника выбросов."}), 400

        db = get_db()
        source = db.get(Source, source_id)
        if source is None:
            return jsonify({"error": "Источник не найден."}), 404

        old_name = source.Name
        source.Name = name
        source.Address = address
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Редактирование",
            "Sources",
            f"Источник #{source.ID_Source}: «{old_name}» -> «{name}» ({address})",
        )
        return jsonify({"source": source.to_dict()})

    @app.delete("/api/sources/<int:source_id>")
    @admin_required
    def delete_source(source_id: int) -> Any:
        db = get_db()
        source = db.get(Source, source_id)
        if source is None:
            return jsonify({"error": "Источник не найден."}), 404

        deleted_name = source.Name
        db.delete(source)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Удаление",
            "Sources",
            f"Удален источник «{deleted_name}» (ID={source_id})",
        )
        return jsonify({"deleted": True, "id": source_id})

    # ------------------------------------------------------------------
    # Emissions CRUD & Analytics API
    # ------------------------------------------------------------------

    @app.get("/api/emissions")
    @login_required
    def list_emissions() -> Any:
        db = get_db()
        source_id = request.args.get("source_id", type=int)
        filter_mode = (request.args.get("filter") or "").strip().lower()

        stmt = (
            select(Emission)
            .options(joinedload(Emission.source))
            .order_by(Emission.ID_Emission)
        )

        if filter_mode in {"min", "max"}:
            agg_fn = func.min(Emission.Count) if filter_mode == "min" else func.max(Emission.Count)
            target_count = db.scalar(select(agg_fn))
            if target_count is None:
                return jsonify({"emissions": []})
            stmt = stmt.where(Emission.Count == target_count)
        elif source_id is not None:
            stmt = stmt.where(Emission.ID_Source == source_id)

        emissions = db.scalars(stmt).all()
        return jsonify({"emissions": [e.to_dict() for e in emissions]})

    @app.get("/api/sources/<int:source_id>/summary")
    @login_required
    def source_summary(source_id: int) -> Any:
        db = get_db()
        source = db.get(Source, source_id)
        if source is None:
            return jsonify({"error": "Источник не найден."}), 404

        total = db.scalar(
            select(func.coalesce(func.sum(Emission.Count), 0.0)).where(
                Emission.ID_Source == source_id
            )
        )
        return jsonify(
            {
                "source_id": source.ID_Source,
                "source_name": source.Name,
                "total": round(float(total or 0.0), 2),
            }
        )

    def _parse_emission_payload(
        db: Session, data: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
        try:
            source_id = int(data.get("source_id"))
        except (TypeError, ValueError):
            return None, (jsonify({"error": "Выберите корректный источник."}), 400)

        source = db.get(Source, source_id)
        if source is None:
            return None, (jsonify({"error": "Указанный источник не найден."}), 404)

        substance = (data.get("substance") or "").strip() or "Не указано"

        try:
            count = float(data.get("count"))
        except (TypeError, ValueError):
            return None, (jsonify({"error": "Укажите корректное количество (т)."}), 400)
        if count < 0.01 or count > 100000:
            return None, (
                jsonify({"error": "Количество должно быть от 0.01 до 100000 т."}),
                400,
            )

        raw_date = (data.get("date") or "").strip()
        if not raw_date:
            normalized_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        else:
            parsed = None
            for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S"):
                try:
                    parsed = datetime.strptime(raw_date, fmt)
                    break
                except ValueError:
                    continue
            if parsed is None:
                return None, (jsonify({"error": "Неверный формат даты."}), 400)
            normalized_date = parsed.strftime("%Y-%m-%d %H:%M:%S")

        return {
            "source_id": source_id,
            "substance": substance,
            "count": round(count, 2),
            "date": normalized_date,
        }, None

    @app.post("/api/emissions")
    @login_required
    def create_emission() -> Any:
        data = request.get_json(silent=True) or {}
        db = get_db()
        parsed, error_resp = _parse_emission_payload(db, data)
        if error_resp is not None or parsed is None:
            return error_resp

        emission = Emission(
            ID_Source=parsed["source_id"],
            Text=parsed["substance"],
            Count=parsed["count"],
            Date=parsed["date"],
        )
        db.add(emission)
        db.commit()
        db.refresh(emission)
        _ = emission.source  # load relation for serialization
        write_audit(
            db,
            g.current_user.Username,
            "Добавление",
            "Emissions",
            (
                f"Добавлен выброс: {parsed['substance']}, "
                f"{parsed['count']:.2f} т. (Источник ID={parsed['source_id']})"
            ),
        )
        return jsonify({"emission": emission.to_dict()}), 201

    @app.put("/api/emissions/<int:emission_id>")
    @login_required
    def update_emission(emission_id: int) -> Any:
        data = request.get_json(silent=True) or {}
        db = get_db()
        emission = db.get(Emission, emission_id)
        if emission is None:
            return jsonify({"error": "Запись о выбросе не найдена."}), 404

        parsed, error_resp = _parse_emission_payload(db, data)
        if error_resp is not None or parsed is None:
            return error_resp

        emission.ID_Source = parsed["source_id"]
        emission.Text = parsed["substance"]
        emission.Count = parsed["count"]
        emission.Date = parsed["date"]
        db.commit()
        db.refresh(emission)
        _ = emission.source
        write_audit(
            db,
            g.current_user.Username,
            "Редактирование",
            "Emissions",
            (
                f"Обновлен выброс #{emission.ID_Emission}: "
                f"{parsed['substance']}, {parsed['count']:.2f} т."
            ),
        )
        return jsonify({"emission": emission.to_dict()})

    @app.delete("/api/emissions/<int:emission_id>")
    @admin_required
    def delete_emission(emission_id: int) -> Any:
        db = get_db()
        emission = db.get(Emission, emission_id)
        if emission is None:
            return jsonify({"error": "Запись о выбросе не найдена."}), 404

        details = (
            f"Удален выброс #{emission.ID_Emission}: "
            f"{emission.Text} ({emission.Count:.2f} т.)"
        )
        db.delete(emission)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Удаление",
            "Emissions",
            details,
        )
        return jsonify({"deleted": True, "id": emission_id})

    # ------------------------------------------------------------------
    # Admin Panel API: Users & AuditLogs
    # ------------------------------------------------------------------

    @app.get("/api/admin/users")
    @admin_required
    def admin_list_users() -> Any:
        db = get_db()
        users = db.scalars(select(User).order_by(User.ID_User)).all()
        return jsonify({"users": [u.to_dict() for u in users]})

    @app.post("/api/admin/users")
    @admin_required
    def admin_create_user() -> Any:
        data = request.get_json(silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        role = (data.get("role") or "User").strip()
        if role not in {"User", "Admin"}:
            return jsonify({"error": "Недопустимая роль пользователя."}), 400
        if not username or not password.strip():
            return jsonify({"error": "Заполните логин и пароль."}), 400

        db = get_db()
        existing = db.scalar(select(User).where(User.Username == username))
        if existing is not None:
            return (
                jsonify({"error": "Пользователь с таким логином уже существует."}),
                409,
            )

        user = User(
            Username=username,
            PasswordHash=compute_sha256(password),
            Role=role,
        )
        db.add(user)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Добавление",
            "Users",
            f"Создан пользователь {username} (роль: {role})",
        )
        return jsonify({"user": user.to_dict()}), 201

    @app.post("/api/admin/users/<int:user_id>/toggle-role")
    @admin_required
    def admin_toggle_role(user_id: int) -> Any:
        db = get_db()
        user = db.get(User, user_id)
        if user is None:
            return jsonify({"error": "Пользователь не найден."}), 404

        if user.ID_User == g.current_user.ID_User:
            return (
                jsonify(
                    {"error": "Нельзя изменить роль собственной активной учётной записи."}
                ),
                400,
            )

        admin_count = db.scalar(
            select(func.count(User.ID_User)).where(User.Role == "Admin")
        )
        if user.Role == "Admin" and (admin_count or 0) <= 1:
            return (
                jsonify({"error": "В системе должен оставаться хотя бы один администратор."}),
                400,
            )

        new_role = "User" if user.Role == "Admin" else "Admin"
        user.Role = new_role
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Редактирование",
            "Users",
            f"Пользователю {user.Username} назначена роль {new_role}",
        )
        return jsonify({"user": user.to_dict()})

    @app.post("/api/admin/users/<int:user_id>/reset-password")
    @admin_required
    def admin_reset_password(user_id: int) -> Any:
        data = request.get_json(silent=True) or {}
        password = data.get("password") or ""
        if not password.strip():
            return jsonify({"error": "Введите новый пароль."}), 400

        db = get_db()
        user = db.get(User, user_id)
        if user is None:
            return jsonify({"error": "Пользователь не найден."}), 404

        user.PasswordHash = compute_sha256(password)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Редактирование",
            "Users",
            f"Обновлен пароль пользователя {user.Username}",
        )
        return jsonify({"updated": True, "username": user.Username})

    @app.delete("/api/admin/users/<int:user_id>")
    @admin_required
    def admin_delete_user(user_id: int) -> Any:
        db = get_db()
        user = db.get(User, user_id)
        if user is None:
            return jsonify({"error": "Пользователь не найден."}), 404

        if user.ID_User == g.current_user.ID_User:
            return (
                jsonify(
                    {"error": "Нельзя удалить собственную активную учётную запись."}
                ),
                400,
            )

        admin_count = db.scalar(
            select(func.count(User.ID_User)).where(User.Role == "Admin")
        )
        if user.Role == "Admin" and (admin_count or 0) <= 1:
            return (
                jsonify({"error": "Нельзя удалить последнего администратора системы."}),
                400,
            )

        deleted_name = user.Username
        db.delete(user)
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Удаление",
            "Users",
            f"Удалена учетная запись {deleted_name}",
        )
        return jsonify({"deleted": True, "id": user_id})

    @app.get("/api/admin/audit")
    @admin_required
    def admin_list_audit() -> Any:
        db = get_db()
        filter_user = (request.args.get("username") or "").strip()

        stmt = select(AuditLog).order_by(
            AuditLog.Timestamp.desc(), AuditLog.ID_Log.desc()
        )
        if filter_user and filter_user != "Все пользователи":
            stmt = stmt.where(AuditLog.Username == filter_user)

        logs = db.scalars(stmt).all()
        usernames = db.scalars(
            select(AuditLog.Username).distinct().order_by(AuditLog.Username)
        ).all()
        return jsonify(
            {
                "logs": [entry.to_dict() for entry in logs],
                "usernames": list(usernames),
            }
        )

    @app.delete("/api/admin/audit")
    @admin_required
    def admin_clear_audit() -> Any:
        db = get_db()
        db.query(AuditLog).delete()
        db.commit()
        write_audit(
            db,
            g.current_user.Username,
            "Очистка",
            "AuditLogs",
            "Журнал аудита очищен администратором",
        )
        return jsonify({"cleared": True})

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
