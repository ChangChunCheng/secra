package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/ChangChunCheng/secra/internal/domain"
)

type assetRepo struct {
	db *bun.DB
}

// NewAssetRepository creates a PostgreSQL-backed AssetRepository.
func NewAssetRepository(db *bun.DB) domain.AssetRepository {
	return &assetRepo{db: db}
}

func normalizeAssetDefaults(asset *domain.Asset) {
	if asset.ID == uuid.Nil {
		asset.ID = uuid.New()
	}
	if asset.AssetType == "" {
		asset.AssetType = "software"
	}
	if asset.SourceFormat == "" {
		asset.SourceFormat = "manual"
	}
	asset.VendorNorm = strings.ToLower(strings.TrimSpace(asset.VendorNorm))
	asset.ProductNorm = strings.ToLower(strings.TrimSpace(asset.ProductNorm))
	asset.Keywords = nonNilStrings(asset.Keywords)
	asset.Metadata = nonNilMap(asset.Metadata)
	now := time.Now().UTC()
	if asset.CreatedAt.IsZero() {
		asset.CreatedAt = now
	}
	if asset.UpdatedAt.IsZero() {
		asset.UpdatedAt = now
	}
}

func (r *assetRepo) Create(ctx context.Context, asset *domain.Asset) error {
	normalizeAssetDefaults(asset)
	_, err := r.db.NewInsert().Model(asset).Returning("*").Exec(ctx)
	return mapPGError(err)
}

func (r *assetRepo) UpsertBatch(ctx context.Context, teamID uuid.UUID, assets []*domain.Asset) (int, int, error) {
	if len(assets) == 0 {
		return 0, 0, nil
	}
	var created, updated int
	err := r.db.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		for _, a := range assets {
			a.TeamID = teamID
			normalizeAssetDefaults(a)

			existing := new(domain.Asset)
			var findErr error
			switch {
			case a.PURL != "":
				findErr = tx.NewSelect().Model(existing).
					Where("asst.team_id = ? AND asst.purl = ?", teamID, a.PURL).
					Limit(1).Scan(ctx)
			case a.CPE != "":
				findErr = tx.NewSelect().Model(existing).
					Where("asst.team_id = ? AND asst.cpe = ?", teamID, a.CPE).
					Limit(1).Scan(ctx)
			default:
				findErr = tx.NewSelect().Model(existing).
					Where("asst.team_id = ? AND asst.name = ? AND asst.vendor_norm = ? AND asst.product_norm = ? AND asst.version = ?",
						teamID, a.Name, a.VendorNorm, a.ProductNorm, a.Version).
					Limit(1).Scan(ctx)
			}

			if findErr == nil {
				a.ID = existing.ID
				a.CreatedAt = existing.CreatedAt
				a.UpdatedAt = time.Now().UTC()
				if _, err := tx.NewUpdate().
					Model(a).
					Column("name", "asset_type", "vendor_norm", "product_norm", "version", "cpe", "purl", "keywords", "source_format", "metadata", "updated_at").
					WherePK().
					Exec(ctx); err != nil {
					return err
				}
				updated++
				continue
			}
			if !errors.Is(findErr, sql.ErrNoRows) {
				return findErr
			}

			if _, err := tx.NewInsert().Model(a).Returning("*").Exec(ctx); err != nil {
				return err
			}
			created++
		}
		return nil
	})
	return created, updated, mapPGError(err)
}

func (r *assetRepo) GetByID(ctx context.Context, teamID, id uuid.UUID) (*domain.Asset, error) {
	asset := new(domain.Asset)
	err := r.db.NewSelect().Model(asset).
		Where("asst.team_id = ? AND asst.id = ?", teamID, id).
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return asset, nil
}

func (r *assetRepo) List(ctx context.Context, filter domain.AssetFilter) ([]*domain.Asset, int64, error) {
	var assets []*domain.Asset
	q := r.db.NewSelect().Model(&assets).Where("asst.team_id = ?", filter.TeamID)

	if qStr := strings.TrimSpace(filter.Query); qStr != "" {
		like := "%" + qStr + "%"
		q = q.Where("(asst.name ILIKE ? OR asst.vendor_norm ILIKE ? OR asst.product_norm ILIKE ? OR asst.cpe ILIKE ? OR asst.purl ILIKE ?)",
			like, like, like, like, like)
	}
	if filter.AssetType != "" {
		q = q.Where("asst.asset_type = ?", filter.AssetType)
	}
	if filter.VendorNorm != "" {
		q = q.Where("asst.vendor_norm = ?", strings.ToLower(strings.TrimSpace(filter.VendorNorm)))
	}
	if filter.ProductNorm != "" {
		q = q.Where("asst.product_norm = ?", strings.ToLower(strings.TrimSpace(filter.ProductNorm)))
	}

	total, err := q.Order("asst.name ASC").
		Limit(filter.Page.Limit()).
		Offset(filter.Page.Offset()).
		ScanAndCount(ctx)
	if err != nil {
		return nil, 0, mapPGError(err)
	}
	return assets, int64(total), nil
}

func (r *assetRepo) ListAllByTeam(ctx context.Context, teamID uuid.UUID) ([]*domain.Asset, error) {
	var assets []*domain.Asset
	err := r.db.NewSelect().Model(&assets).
		Where("asst.team_id = ?", teamID).
		Order("asst.name ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return assets, nil
}

func (r *assetRepo) ListAll(ctx context.Context) ([]*domain.Asset, error) {
	var assets []*domain.Asset
	err := r.db.NewSelect().Model(&assets).
		Order("asst.team_id ASC", "asst.name ASC").
		Scan(ctx)
	if err != nil {
		return nil, mapPGError(err)
	}
	return assets, nil
}

func (r *assetRepo) Update(ctx context.Context, asset *domain.Asset) error {
	asset.VendorNorm = strings.ToLower(strings.TrimSpace(asset.VendorNorm))
	asset.ProductNorm = strings.ToLower(strings.TrimSpace(asset.ProductNorm))
	asset.Keywords = nonNilStrings(asset.Keywords)
	asset.Metadata = nonNilMap(asset.Metadata)
	asset.UpdatedAt = time.Now().UTC()

	res, err := r.db.NewUpdate().
		Model(asset).
		Column("name", "asset_type", "vendor_norm", "product_norm", "version", "cpe", "purl", "keywords", "source_format", "metadata", "updated_at").
		Where("id = ? AND team_id = ?", asset.ID, asset.TeamID).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *assetRepo) Delete(ctx context.Context, teamID, id uuid.UUID) error {
	res, err := r.db.NewDelete().
		Model((*domain.Asset)(nil)).
		Where("team_id = ? AND id = ?", teamID, id).
		Exec(ctx)
	if err != nil {
		return mapPGError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *assetRepo) DeleteAllByTeam(ctx context.Context, teamID uuid.UUID) error {
	_, err := r.db.NewDelete().
		Model((*domain.Asset)(nil)).
		Where("team_id = ?", teamID).
		Exec(ctx)
	return mapPGError(err)
}
