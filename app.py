"""
  /                              — список всех рецептов
  /recipes/<id>/                 — страница рецепта
  /recipes/<id>/api              — ингредиенты в граммах (JSON)
  /login, /logout                — вход/выход админа
  /recipes/<id>/edit             — правка текста рецепта (только админ)
"""

import json
import os
import secrets
from functools import wraps
from pathlib import Path

from flask import (
    Flask, abort, jsonify, redirect, render_template,
    request, session, url_for, flash,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).parent
RECIPES_FILE = BASE_DIR / "recipes.json"

app = Flask(__name__)

# секрет и пароль дефолтами.
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
# пароль хранится в виде хэша
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD", "postavte4pozhaluista")


# хранилище рецептов
def load_recipes():
    with RECIPES_FILE.open(encoding="utf-8") as f:
        return json.load(f)


def save_recipes(recipes):
    # пишем во временный файл и подменяем
    tmp = RECIPES_FILE.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(recipes, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    tmp.replace(RECIPES_FILE)


def get_recipe(recipe_id):
    for r in load_recipes():
        if r["id"] == recipe_id:
            return r
    return None


# авторизация
def is_admin():
    return session.get("is_admin", False)


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not is_admin():
            flash("Нужно войти как администратор.")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


# защита от CSRF
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(16)
        session["csrf_token"] = token
    return token


def check_csrf():
    sent = request.form.get("csrf_token", "")
    real = session.get("csrf_token", "")
    if not real or not secrets.compare_digest(sent, real):
        abort(400, "Неверный CSRF-токен.")


# is_admin и csrf_token доступный во всех шаблонах
@app.context_processor
def inject_globals():
    return {"is_admin": is_admin(), "csrf_token": get_csrf_token()}


# публичные маршруты
@app.route("/")
def index():
    recipes = load_recipes()
    # по категориям для аккуратного вывода
    categories = {}
    for r in recipes:
        categories.setdefault(r["category"], []).append(r)
    return render_template("index.html", categories=categories, total=len(recipes))


@app.route("/recipes/<int:recipe_id>/")
def recipe_page(recipe_id):
    recipe = get_recipe(recipe_id)
    if recipe is None:
        abort(404)
    total_grams = sum(i["grams"] for i in recipe["ingredients"])
    return render_template("recipe.html", recipe=recipe, total_grams=total_grams)


@app.route("/recipes/<int:recipe_id>/api")
def recipe_api(recipe_id):
    """Отдаёт ингредиенты рецепта в граммах в формате JSON."""
    recipe = get_recipe(recipe_id)
    if recipe is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify({
        "id": recipe["id"],
        "title": recipe["title"],
        "ingredients": recipe["ingredients"],
        "total_grams": sum(i["grams"] for i in recipe["ingredients"]),
    })


# авторизация
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == ADMIN_USERNAME and check_password_hash(
            ADMIN_PASSWORD_HASH, password
        ):
            session["is_admin"] = True
            flash("Вы вошли как администратор.")
            nxt = request.args.get("next") or url_for("index")
            # только локальные редиректы
            if not nxt.startswith("/"):
                nxt = url_for("index")
            return redirect(nxt)
        flash("Неверный логин или пароль.")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.pop("is_admin", None)
    flash("Вы вышли из админ-режима.")
    return redirect(url_for("index"))


# редактирование (только админ)
@app.route("/recipes/<int:recipe_id>/edit", methods=["GET", "POST"])
@admin_required
def edit_recipe(recipe_id):
    recipes = load_recipes()
    recipe = next((r for r in recipes if r["id"] == recipe_id), None)
    if recipe is None:
        abort(404)

    if request.method == "POST":
        check_csrf()
        recipe["title"] = request.form.get("title", recipe["title"]).strip()
        recipe["summary"] = request.form.get("summary", recipe["summary"]).strip()
        # шаги приходят построчно из textarea
        steps_raw = request.form.get("steps", "")
        recipe["steps"] = [s.strip() for s in steps_raw.splitlines() if s.strip()]
        save_recipes(recipes)
        flash("Изменения сохранены.")
        return redirect(url_for("recipe_page", recipe_id=recipe_id))

    return render_template("edit.html", recipe=recipe)


# обработка ошибок
@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404


if __name__ == "__main__":
    app.run(debug=True, port=5000)
