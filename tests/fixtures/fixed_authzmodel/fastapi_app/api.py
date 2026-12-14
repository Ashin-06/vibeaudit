from fastapi import APIRouter, Depends, HTTPException

from .deps import get_current_user, get_db, require_admin
from .models import Board, Card, Report

router = APIRouter()


@router.get("/reports/{report_id}")
def read_report(report_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    return db.query(Report).filter(Report.id == report_id, Report.owner_id == user.id).first()


@router.get("/reports/{report_id}/export")
def export_report(report_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    report = db.query(Report).filter(Report.id == report_id, Report.owner_id == user.id).first()
    return {"rows": report.rows}


@router.delete("/boards/{board_id}/cards/{card_id}")
def delete_card(board_id: int, card_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    board = db.get(Board, board_id)
    if board.owner_id != user.id:
        raise HTTPException(403)
    card = db.get(Card, card_id)
    if card.board_id != board.id:
        raise HTTPException(404)
    db.delete(card)
    db.commit()


@router.put("/boards/{board_id}/settings", dependencies=[Depends(require_admin)])
def update_board_settings(board_id: int, db=Depends(get_db)):
    db.query(Board).filter(Board.id == board_id).update({"locked": True})


@router.post("/boards/{board_id}/archive", dependencies=[Depends(require_admin)])
def archive_board(board_id: int, db=Depends(get_db)):
    db.query(Board).filter(Board.id == board_id).update({"archived": True})


@router.delete("/boards/{board_id}", dependencies=[Depends(require_admin)])
def delete_board(board_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    db.query(Board).filter(Board.id == board_id).delete()
